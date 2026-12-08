# Keep Go mobile JNI bridge classes & callbacks intact under R8 minification
-keep class aethermobile.** { *; }
-keep interface aethermobile.** { *; }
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
-keep class com.aether.vpn.AetherWidgetProvider$ToggleReceiver { *; }

# Preserve Kotlin metadata, annotations, and stack trace line numbers
-keepattributes *Annotation*,Signature,InnerClasses,EnclosingMethod,SourceFile,LineNumberTable
-keep class kotlin.Metadata { *; }
