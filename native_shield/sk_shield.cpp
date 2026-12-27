#include <jni.h>
#include <string>
#include <fstream>
#include <algorithm>
#include <cstring>
#include <cstdlib>
#include <unistd.h>
#include <sys/syscall.h>
#include <fcntl.h>

static bool hasHookInMaps() {
    std::ifstream maps("/proc/self/maps");
    if (!maps.is_open()) return false;
    std::string line;
    const char* bad[] = {
        "frida", "xposed", "lsposed", "edxposed", "substrate",
        "libdobby", "libwhale", "libpine", "liblsplant",
        "sigkill", "kill_signature", "bin.mt", "npmanager", "libsandhook"
    };
    while (std::getline(maps, line)) {
        std::string low = line;
        std::transform(low.begin(), low.end(), low.begin(), ::tolower);
        for (const char* b : bad) {
            if (low.find(b) != std::string::npos) return true;
        }
    }
    return false;
}

static bool isBeingTraced() {
    std::ifstream status("/proc/self/status");
    if (!status.is_open()) return false;
    std::string line;
    while (std::getline(status, line)) {
        if (line.rfind("TracerPid:", 0) == 0) {
            int pid = std::atoi(line.c_str() + 10);
            return pid > 0;
        }
    }
    return false;
}

static bool apkReadableDirect(const char* path) {
    // Raw Linux openat syscall bypasses libc open() hooks used by IO-redirect signature killers
    long fd = syscall(__NR_openat, AT_FDCWD, path, O_RDONLY, 0);
    if (fd < 0) return false;
    unsigned char hdr[4] = {0};
    long n = syscall(__NR_read, fd, hdr, 4);
    syscall(__NR_close, fd);
    // Must start with ZIP magic PK\x03\x04
    return (n == 4 && hdr[0] == 0x50 && hdr[1] == 0x4B && hdr[2] == 0x03 && hdr[3] == 0x04);
}

extern "C" JNIEXPORT jboolean JNICALL
Java_com_sk_assistant_security_NativeShieldBridge_nativeVerify(
        JNIEnv* env, jobject /* thiz */, jstring jPkg, jstring jApkPath) {
    const char* pkg = env->GetStringUTFChars(jPkg, nullptr);
    const char* apk = env->GetStringUTFChars(jApkPath, nullptr);
    bool ok = (pkg != nullptr && std::strcmp(pkg, "com.sk.assistant") == 0);
    if (ok && hasHookInMaps()) ok = false;
    if (ok && isBeingTraced()) ok = false;
    if (ok && (apk == nullptr || !apkReadableDirect(apk))) ok = false;
    if (pkg) env->ReleaseStringUTFChars(jPkg, pkg);
    if (apk) env->ReleaseStringUTFChars(jApkPath, apk);
    return ok ? JNI_TRUE : JNI_FALSE;
}
