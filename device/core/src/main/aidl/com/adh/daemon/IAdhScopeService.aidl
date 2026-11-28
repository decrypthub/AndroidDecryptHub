package com.adh.daemon;

/** Current Manager surface; no historical transaction layout or full-policy replacement. */
interface IAdhScopeService {
    int getProtocolVersion();
    boolean isModulePresent();
    boolean isLoaderActive();
    String getModuleVersion();
    String listApplications();
    byte[] getApplicationIconPng(String packageName);
    String controlPackage(String packageName, String action);
    String listCaCerts();
    int putCaCert(in byte[] encoded);
    boolean deleteCaCert(String fileName);
    boolean rebootDevice();
    String getScopeSnapshotJson();
    String getHookPlanStateJson(String packageName);
    String revokeHookPlanJson(String packageName, String deploymentId, long cacheRevision, long stateRevision);
    String patchScopePackagesJson(String packagesJson, String scopeRevision, long stateRevision);
    String getConnectionStateJson();
    String configureLanJson(boolean enabled, String address, int port, long stateRevision);
    String revokePairingJson(String grantId, long stateRevision);
}
