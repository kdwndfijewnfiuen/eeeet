#import <Foundation/Foundation.h>
#import <objc/runtime.h>
#import <dlfcn.h>
#import <sys/sysctl.h>
#import <sys/types.h>
#import <mach/mach.h>
#import <mach-o/dyld.h>
#import <string.h>
#import <stdlib.h>
#import <unistd.h>
#import "fishhook.h"

#ifndef PT_DENY_ATTACH
#define PT_DENY_ATTACH 31
#endif

static BOOL should_hide_image(const char *name) {
  if (!name) return NO;
  const char *keys[] = {
    "AppGuardBypass", "Substrate", "substrate", "libhooker", "ellekit",
    "substitute", "TweakInject", "frida", "Frida", "gadget",
    "h5gg", "H5GG", "h5frida", "cycript", "FLEX", "Cydia", NULL
  };
  for (int i = 0; keys[i]; i++) {
    if (strstr(name, keys[i])) return YES;
  }
  return NO;
}

static int (*orig_ptrace)(int, pid_t, caddr_t, int) = NULL;
static int (*orig_sysctl)(int *, u_int, void *, size_t *, void *, size_t) = NULL;
static int (*orig_sysctlbyname)(const char *, void *, size_t *, void *, size_t) = NULL;
static uint32_t (*orig_dyld_image_count)(void) = NULL;
static const char *(*orig_dyld_get_image_name)(uint32_t) = NULL;
static const struct mach_header *(*orig_dyld_get_image_header)(uint32_t) = NULL;
static intptr_t (*orig_dyld_get_image_vmaddr_slide)(uint32_t) = NULL;
static kern_return_t (*orig_task_threads)(task_t, thread_act_array_t *, mach_msg_type_number_t *) = NULL;
static void (*orig_abort)(void) = NULL;

static int hooked_ptrace(int request, pid_t pid, caddr_t addr, int data) {
  if (request == PT_DENY_ATTACH || request == 31) {
    return 0;
  }
  if (orig_ptrace) return orig_ptrace(request, pid, addr, data);
  return 0;
}

static int hooked_sysctl(int *name, u_int namelen, void *oldp, size_t *oldlenp,
                         void *newp, size_t newlen) {
  int ret = orig_sysctl ? orig_sysctl(name, namelen, oldp, oldlenp, newp, newlen) : -1;
  if (ret == 0 && name && namelen >= 4 && oldp && oldlenp) {
    if (name[0] == CTL_KERN && name[1] == KERN_PROC && name[2] == KERN_PROC_PID) {
      if (*oldlenp >= sizeof(struct kinfo_proc)) {
        struct kinfo_proc *info = (struct kinfo_proc *)oldp;
        info->kp_proc.p_flag &= ~P_TRACED;
      }
    }
  }
  return ret;
}

static int hooked_sysctlbyname(const char *name, void *oldp, size_t *oldlenp,
                               void *newp, size_t newlen) {
  int ret = orig_sysctlbyname ? orig_sysctlbyname(name, oldp, oldlenp, newp, newlen) : -1;
  if (ret == 0 && name && oldp && oldlenp &&
      strncmp(name, "kern.proc", 9) == 0 &&
      *oldlenp >= sizeof(struct kinfo_proc)) {
    struct kinfo_proc *info = (struct kinfo_proc *)oldp;
    info->kp_proc.p_flag &= ~P_TRACED;
  }
  return ret;
}

static uint32_t map_visible_index(uint32_t visibleIndex) {
  uint32_t realCount = orig_dyld_image_count ? orig_dyld_image_count() : 0;
  uint32_t seen = 0;
  for (uint32_t i = 0; i < realCount; i++) {
    const char *n = orig_dyld_get_image_name ? orig_dyld_get_image_name(i) : NULL;
    if (should_hide_image(n)) continue;
    if (seen == visibleIndex) return i;
    seen++;
  }
  return realCount;
}

static uint32_t hooked_dyld_image_count(void) {
  uint32_t realCount = orig_dyld_image_count();
  uint32_t c = 0;
  for (uint32_t i = 0; i < realCount; i++) {
    if (!should_hide_image(orig_dyld_get_image_name(i))) c++;
  }
  return c;
}

static const char *hooked_dyld_get_image_name(uint32_t image_index) {
  return orig_dyld_get_image_name(map_visible_index(image_index));
}

static const struct mach_header *hooked_dyld_get_image_header(uint32_t image_index) {
  return orig_dyld_get_image_header(map_visible_index(image_index));
}

static intptr_t hooked_dyld_get_image_vmaddr_slide(uint32_t image_index) {
  return orig_dyld_get_image_vmaddr_slide(map_visible_index(image_index));
}

static kern_return_t hooked_task_threads(task_t task,
                                         thread_act_array_t *threads,
                                         mach_msg_type_number_t *count) {
  return orig_task_threads ? orig_task_threads(task, threads, count) : KERN_FAILURE;
}

static void hooked_abort(void) {
  NSLog(@"[AppGuardBypass] abort() blocked");
}

static void swizzle_if_present(const char *clsName, const char *selName, IMP newImp) {
  Class cls = objc_getClass(clsName);
  if (!cls) return;
  SEL sel = sel_registerName(selName);
  Method m = class_getInstanceMethod(cls, sel);
  if (!m) m = class_getClassMethod(cls, sel);
  if (!m) return;
  method_setImplementation(m, newImp);
  NSLog(@"[AppGuardBypass] swizzled %s %s", clsName, selName);
}

static BOOL always_no(id self, SEL _cmd) { (void)self; (void)_cmd; return NO; }

static void install_objc_soft_hooks(void) {
  const char *classes[] = {
    "AppGuardManager", "AGAppGuard", "AppGuard", "NHNAppGuard",
    "AppGuardService", "AGProtect", NULL
  };
  const char *boolSels[] = {
    "isDebuggerAttached", "isDebugger", "isJailbroken", "isJailBroken",
    "isRooted", "isTampered", "isCracked", "isInjected", "isHooked",
    "isReverseEngineered", NULL
  };
  for (int c = 0; classes[c]; c++) {
    for (int s = 0; boolSels[s]; s++) {
      swizzle_if_present(classes[c], boolSels[s], (IMP)always_no);
    }
  }
  int n = objc_getClassList(NULL, 0);
  if (n <= 0 || n > 20000) return;
  Class *list = (Class *)malloc(sizeof(Class) * (size_t)n);
  if (!list) return;
  n = objc_getClassList(list, n);
  for (int i = 0; i < n; i++) {
    const char *cn = class_getName(list[i]);
    if (!cn) continue;
    if (!(strstr(cn, "AppGuard") || strstr(cn, "AntiDebug") ||
          strstr(cn, "Jailbreak") || strstr(cn, "SecurityCheck")))
      continue;
    for (int s = 0; boolSels[s]; s++) {
      swizzle_if_present(cn, boolSels[s], (IMP)always_no);
    }
  }
  free(list);
}

static void install_hooks(void) {
  struct rebinding rebs[] = {
    {"ptrace", (void *)hooked_ptrace, (void **)&orig_ptrace},
    {"sysctl", (void *)hooked_sysctl, (void **)&orig_sysctl},
    {"sysctlbyname", (void *)hooked_sysctlbyname, (void **)&orig_sysctlbyname},
    {"_dyld_image_count", (void *)hooked_dyld_image_count, (void **)&orig_dyld_image_count},
    {"_dyld_get_image_name", (void *)hooked_dyld_get_image_name, (void **)&orig_dyld_get_image_name},
    {"_dyld_get_image_header", (void *)hooked_dyld_get_image_header, (void **)&orig_dyld_get_image_header},
    {"_dyld_get_image_vmaddr_slide", (void *)hooked_dyld_get_image_vmaddr_slide, (void **)&orig_dyld_get_image_vmaddr_slide},
    {"task_threads", (void *)hooked_task_threads, (void **)&orig_task_threads},
    {"abort", (void *)hooked_abort, (void **)&orig_abort},
  };
  rebind_symbols(rebs, sizeof(rebs) / sizeof(rebs[0]));
  install_objc_soft_hooks();
  NSLog(@"[AppGuardBypass] hooks installed");
}

__attribute__((constructor))
static void AppGuardBypassInit(void) {
  install_hooks();
}
