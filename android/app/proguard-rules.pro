# Keep Go mobile JNI bridge classes intact if R8/ProGuard minification is enabled
-keep class aethermobile.** { *; }
-keep class go.** { *; }
-dontwarn aethermobile.**
-dontwarn go.**
