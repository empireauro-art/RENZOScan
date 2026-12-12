-repackageclasses ''
-allowaccessmodification

# Preserve the root scanner/executor and the provider-record pipeline exactly by name and members.
# R8 may still optimize reachable code; unused UI code and unused members outside these classes can shrink.
-keep,allowoptimization class com.renzo.idscanner.RootAttributionScanner { *; }
-keep,allowoptimization class com.renzo.idscanner.RootAttributionScanner$* { *; }
-keep,allowoptimization class com.renzo.idscanner.RootShellExecutor { *; }
-keep,allowoptimization class com.renzo.idscanner.RootShellExecutor$* { *; }
-keep,allowoptimization class com.renzo.idscanner.SelectionExport { *; }
-keep,allowoptimization class com.renzo.idscanner.Provider* { *; }
-keep,allowoptimization class com.renzo.idscanner.Record* { *; }
-keep,allowoptimization class com.renzo.idscanner.SdkScanner { *; }
-keep,allowoptimization class com.renzo.idscanner.SingularValueValidator { *; }
-keep,allowoptimization class com.renzo.idscanner.ScanStatus { *; }
-keep,allowoptimization class com.renzo.idscanner.ScanTraceLogger { *; }

# Keep the Play Services Advertising ID API used by device identifier discovery.
-keep,allowoptimization class com.google.android.gms.ads.identifier.** { *; }
