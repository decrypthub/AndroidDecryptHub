# Keep Binder / AIDL interface contract with Root ADH Device Daemon.
-keep interface com.adh.daemon.IAdhScopeService { *; }
-keep class com.adh.daemon.IAdhScopeService$* { *; }

# Keep exported ContentProvider and launcher Activity entry points explicitly.
-keep class com.adh.manager.MainActivity { *; }
-keep class com.adh.manager.ipc.DaemonBinderProvider { *; }
