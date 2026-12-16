// Includes a selected original/modified controller TU so bounded storage is observable.
#include "runtime_control_under_test.cpp"
#include <cassert>
static std::string response;
extern "C" int send_line(int, const char *s) { response=s; return 0; }
extern "C" int adh_controller_cleanup_resource(const char *kind,const char*,uint64_t) {
    return !strcmp(kind,"inert")?2:!strcmp(kind,"unresolved")?0:1;
}
int main(int argc,char**) {
    assert(adh_controller_epoch_active(0)==1);
    if(argc>1) {
        adh_controller_resource("bootstrap","authenticated-fixture",0);
        assert(adh_controller_epoch_active(0)==1);
        puts("epoch zero remains active during bootstrap effects"); return 0;
    }
    assert(adh_controller_peer_begin(getpid(),0)==0);
    AdhControllerRequest request{};
    request.principal_id="fixture"; request.operation_id="claim";
    request.expected_version="0"; request.lease_ms=120000;
    assert(adh_controller_control(-1,"fixture","controller_acquire",&request)==0);
    assert(response.find("\"ok\":true")!=std::string::npos);
    uint64_t epoch=owner.epoch;
    assert(epoch && adh_controller_epoch_active(epoch)==1 && adh_controller_epoch_active(0)==0);
    uint64_t previous=resource_generation;
    for(unsigned n=0;n<700;n++) {
        if(!adh_controller_install_permitted(epoch)) { printf("resource lockout at cycle %u\n",n); return 1; }
        std::string key=std::to_string(n);
        adh_controller_resource("bulk",key.c_str(),epoch);
        adh_controller_resource_done("bulk",key.c_str(),epoch,1);
        assert(resource_generation>previous); previous=resource_generation;
        assert(resources.size()<=512);
    }
    puts("700 sequential prepare/release receipts, no lockout; resourceVersion monotonic");
    adh_controller_resource("inert","keep",epoch); adh_controller_resource_done("inert","keep",epoch,2);
    adh_controller_resource("unresolved","keep",epoch); adh_controller_resource_done("unresolved","keep",epoch,0);
    for(unsigned n=0;n<510;n++){std::string key=std::to_string(n);adh_controller_resource("live",key.c_str(),epoch);}
    assert(!adh_controller_install_permitted(epoch));
    for(unsigned n=0;n<510;n++){std::string key=std::to_string(n);adh_controller_resource_done("live",key.c_str(),epoch,1);}
    assert(adh_controller_install_permitted(epoch));
    adh_controller_resource("bulk","next",epoch); adh_controller_resource_done("bulk","next",epoch,1);
    bool inert=false,unresolved=false;
    for(const auto&r:resources){inert|=r.kind=="inert"&&r.state=="inert-retained";unresolved|=r.kind=="unresolved"&&r.state=="residual";}
    assert(inert&&unresolved);
    std::string id=owner.id,token=owner.token,epoch_text=std::to_string(epoch),v=std::to_string(version);
    request.controller_id=id.c_str();request.token=token.c_str();request.epoch=epoch_text.c_str();request.expected_version=v.c_str();request.cleanup="owned-only";
    adh_controller_control(-1,"fixture","controller_revoke",&request);
    assert(response.find("\"cleanupComplete\":false")!=std::string::npos);
    assert(!adh_controller_epoch_active(epoch)&&!adh_controller_epoch_active(0));
    v=std::to_string(version);std::string rv=std::to_string(resource_generation);
    request.expected_version=v.c_str();request.expected_resource_version=rv.c_str();request.disposition="cleanup";request.acknowledge=1;
    adh_controller_control(-1,"fixture","controller_recover",&request);
    assert(response.find("RESIDUAL_REMAINS")!=std::string::npos);
    puts("512 retained cap; inert/residual retained; revoke fences epoch zero; RESIDUAL_REMAINS preserved");
}
