# Keep Go mobile JNI bridge classes & callbacks intact under R8 minification
-keep class aethermobile.** { *; }
-keep class go.** { *; }
-keep interface go.** { *; }
-dontwarn aethermobile.**
-dontwarn go.**

# Keep Android entry points & services declared in AndroidManifest.xml
-keep class com.aether.vpn.MainActivity { *; }
-keep class com.aether.vpn.AetherVpnService { *; }
-keep class com.aether.vpn.AetherTileService { *; }
-keep class com.aether.vpn.BootReceiver { *; }
-keep class com.aether.vpn.AetherWidgetProvider { *; }

# Preserve Kotlin metadata & annotations for Compose runtime
-keepattributes *Annotation*,Signature,InnerClasses,EnclosingMethod
-keep class kotlin.Metadata { *; }
