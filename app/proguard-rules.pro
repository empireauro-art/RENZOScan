-repackageclasses ''
-allowaccessmodification

# Keep app entry points, reflection targets, persisted model classes and scanner helpers stable.
-keep,allowoptimization class com.renzo.idscanner.** { *; }
-keep,allowoptimization interface com.renzo.idscanner.** { *; }

# Keep the Play Services Advertising ID API used by device identifier discovery.
-keep,allowoptimization class com.google.android.gms.ads.identifier.** { *; }
