# Add project specific ProGuard rules here.
# You can control the set of applied configuration files using the
# proguardFiles setting in build.gradle.
#
# For more details, see
#   http://developer.android.com/guide/developing/tools/proguard.html

# If your project uses WebView with JS, uncomment the following
# and specify the fully qualified class name to the JavaScript interface
# class:
#-keepclassmembers class fqcn.of.javascript.interface.for.webview {
#   public *;
#}

# Uncomment this to preserve the line number information for
# debugging stack traces.
#-keepattributes SourceFile,LineNumberTable

# If you keep the line number information, uncomment this to
# hide the original source file name.
#-renamesourcefileattribute SourceFile

# Lockwell: Rust calls into these by name (JNI), and Tauri finds the plugin by name.
-keep class app.lockwell.android.Native { *; }
-keep class app.lockwell.android.LockwellPlugin { *; }
-keep class app.lockwell.android.SealArgs { *; }
-keep class app.lockwell.android.OpenArgs { *; }
-keep class app.lockwell.android.CopyArgs { *; }
