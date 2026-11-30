import tls from 'node:tls';
import {isIP} from 'node:net';
import {randomBytes,randomUUID,createHash,X509Certificate} from 'node:crypto';
import {DeviceRpcClient,verifyHello,deviceFail,DeviceError,type DevicePeer} from '../device_protocol.ts';
import type {DeviceConnection} from './device_transport.ts';
import {checkpoint} from '../execution_context.ts';

/** Explicit opt-in trusted LAN. TLS encrypts traffic; there is no client enrollment.
 * First contact learns the installation on the selected endpoint, NOT an authenticated
 * person. Subsequent connections retain the installation/generation checks. */
export class LanDeviceTransport {
  async connect(peer:DevicePeer|undefined,ownerId:string,address:string,port:number):Promise<DeviceConnection>{
    if(!isIP(address)||!Number.isInteger(port)||port<1||port>65535)deviceFail('INVALID_ARGUMENT','select an explicit numeric LAN address and port');
    checkpoint();
    let fingerprint='';
    const stream=await new Promise<tls.TLSSocket>((resolve,reject)=>{
      const socket=tls.connect({host:address,port,minVersion:'TLSv1.2',rejectUnauthorized:false});
      const timer=setTimeout(()=>{socket.destroy();reject(new DeviceError('TLS_TIMEOUT','TLS connection deadline expired'));},5000);
      socket.once('error',()=>{clearTimeout(timer);reject(new DeviceError('TLS_FAILED','TLS transport could not be established'));});
      socket.once('secureConnect',()=>{
        clearTimeout(timer);
        try{
          const raw=socket.getPeerCertificate().raw;if(!raw||raw.length>16384)throw Error();const cert=new X509Certificate(raw);
          const der=cert.publicKey.export({type:'spki',format:'der'}) as Buffer;
          fingerprint=createHash('sha256').update(der).digest('hex');
          if(peer&&fingerprint!==peer.identityFingerprint||!cert.verify(cert.publicKey)||Date.now()<Date.parse(cert.validFrom)||Date.now()>Date.parse(cert.validTo))throw Error();
          resolve(socket);
        }catch{socket.destroy();reject(new DeviceError('TLS_IDENTITY_MISMATCH','TLS certificate is invalid or the selected installation changed'));}
      });
    });
    const rpc=new DeviceRpcClient(stream);
    try{
      checkpoint();const id=randomUUID(),nonce=randomBytes(32).toString('hex');
      // ownerId is a public correlation identifier, not a password or authority.
      const reply=await rpc.request('device.hello',{clientNonce:nonce,authentication:{type:'lan-open',clientId:ownerId}},undefined,undefined,5000,id);
      const advertised=JSON.parse(Buffer.from(reply.payload,'base64').toString('utf8'));
      const verified=verifyHello(reply,{schemaVersion:1,deviceId:peer?.deviceId??advertised.deviceId,identityFingerprint:fingerprint,token:''},id,nonce);
      return {id:randomUUID(),transport:'lan',address,port,peer:verified,rpc,tlsVersion:stream.getProtocol()||undefined,close:async()=>{rpc.close();return {removed:false,confirmed:true};}};
    }catch(error){rpc.close();throw error;}
  }
}
