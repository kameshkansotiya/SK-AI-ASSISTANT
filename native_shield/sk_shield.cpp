#include <jni.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <ctype.h>
#include <unistd.h>
#include <sys/syscall.h>
#include <fcntl.h>

static int hasHookInMaps(void) {
    FILE* f = fopen("/proc/self/maps", "r");
    if (!f) return 0;
    static const char* bad[] = {
        "frida", "xposed", "lsposed", "edxposed", "substrate",
        "libdobby", "libwhale", "libpine", "liblsplant",
        "sigkill", "kill_signature", "bin.mt", "npmanager", "libsandhook"
    };
    const size_t nBad = sizeof(bad) / sizeof(bad[0]);
    char line[1024];
    int found = 0;
    while (fgets(line, sizeof(line), f)) {
        for (char* p = line; *p; ++p) {
            *p = (char)tolower((unsigned char)*p);
        }
        for (size_t i = 0; i < nBad; ++i) {
            if (strstr(line, bad[i]) != nullptr) {
                found = 1;
                break;
            }
        }
        if (found) break;
    }
    fclose(f);
    return found;
}

static int isBeingTraced(void) {
    FILE* f = fopen("/proc/self/status", "r");
    if (!f) return 0;
    char line[256];
    int traced = 0;
    while (fgets(line, sizeof(line), f)) {
        if (strncmp(line, "TracerPid:", 10) == 0) {
            if (atoi(line + 10) > 0) traced = 1;
            break;
        }
    }
    fclose(f);
    return traced;
}

static int apkReadableDirect(const char* path) {
    long fd = syscall(__NR_openat, AT_FDCWD, path, O_RDONLY, 0);
    if (fd < 0) return 0;
    unsigned char hdr[4] = {0, 0, 0, 0};
    long n = syscall(__NR_read, fd, hdr, 4);
    syscall(__NR_close, fd);
    return (n == 4 && hdr[0] == 0x50 && hdr[1] == 0x4B && hdr[2] == 0x03 && hdr[3] == 0x04);
}

extern "C" JNIEXPORT jboolean JNICALL
Java_com_sk_assistant_security_NativeShieldBridge_nativeVerify(
        JNIEnv* env, jobject /* thiz */, jstring jPkg, jstring jApkPath) {
    const char* pkg = jPkg ? env->GetStringUTFChars(jPkg, nullptr) : nullptr;
    const char* apk = jApkPath ? env->GetStringUTFChars(jApkPath, nullptr) : nullptr;

    int ok = (pkg != nullptr && strcmp(pkg, "com.sk.assistant") == 0);
    if (ok && hasHookInMaps()) ok = 0;
    if (ok && isBeingTraced()) ok = 0;
    if (ok && (apk == nullptr || !apkReadableDirect(apk))) ok = 0;

    if (pkg) env->ReleaseStringUTFChars(jPkg, pkg);
    if (apk) env->ReleaseStringUTFChars(jApkPath, apk);
    return ok ? JNI_TRUE : JNI_FALSE;
}
