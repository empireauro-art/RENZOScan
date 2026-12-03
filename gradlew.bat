@echo off
setlocal
set "BASE=%~dp0"
set "WRAPPER_JAR=%BASE%gradle\wrapper\gradle-wrapper.jar"

if exist "%WRAPPER_JAR%" goto use_wrapper
where gradle >nul 2>nul
if not errorlevel 1 goto use_system_gradle
goto bootstrap_gradle

:use_wrapper
java -classpath "%WRAPPER_JAR%" org.gradle.wrapper.GradleWrapperMain %*
exit /b %ERRORLEVEL%

:use_system_gradle
gradle %*
exit /b %ERRORLEVEL%

:bootstrap_gradle
set "DIST_DIR=%BASE%.gradle-dist"
set "GRADLE_HOME=%DIST_DIR%\gradle-8.7"
set "GRADLE_ZIP=%DIST_DIR%\gradle-8.7-bin.zip"
if exist "%GRADLE_HOME%\bin\gradle.bat" goto run_downloaded_gradle
if not exist "%DIST_DIR%" mkdir "%DIST_DIR%"
echo Downloading the official Gradle 8.7 distribution...
powershell -NoProfile -ExecutionPolicy Bypass -Command "$ProgressPreference='SilentlyContinue'; Invoke-WebRequest -Uri 'https://services.gradle.org/distributions/gradle-8.7-bin.zip' -OutFile $env:GRADLE_ZIP"
if errorlevel 1 goto download_failed
powershell -NoProfile -ExecutionPolicy Bypass -Command "Expand-Archive -LiteralPath $env:GRADLE_ZIP -DestinationPath $env:DIST_DIR -Force"
if errorlevel 1 goto extract_failed

:run_downloaded_gradle
call "%GRADLE_HOME%\bin\gradle.bat" %*
exit /b %ERRORLEVEL%

:download_failed
echo Gradle download failed. Check your internet connection or install Gradle 8.7.
exit /b 1

:extract_failed
echo Gradle extraction failed.
exit /b 1
