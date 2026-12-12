-repackageclasses ''
-allowaccessmodification

# Keep app entry points, reflection targets, persisted model classes and scanner helpers stable.
-keep class com.renzo.idscanner.** { *; }
-keep interface com.renzo.idscanner.** { *; }

# Keep the Play Services Advertising ID API used by device identifier discovery.
-keep class com.google.android.gms.ads.identifier.** { *; }
