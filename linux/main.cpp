// sandbox.cpp — a single-file rootless Linux sandbox (C++17, no dependencies)
//
// Isolation: user + mount + PID + UTS + IPC namespaces (optional net namespace).
// Filesystem: fresh root built from read-only host binds (/usr, /etc, /opt, ...)
//             + private tmpfs for /tmp /run /var /home /dev.
// GPU:        --gpu auto|nvidia|dri|none  (/dev/nvidia* and/or /dev/dri binds)
// Network:    --net host|none|user        (user = isolated + slirp4netns)
// Hardening:  --seccomp (BPF blocklist), nosuid/nodev/ro binds, new session.
//
// Build:  g++ -std=c++17 -O2 -Wall -o sandbox sandbox.cpp
// Usage:  ./sandbox --seccomp --net user --gpu auto -- /bin/sh

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <cstdarg>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <sched.h>
#include <signal.h>
#include <sys/ioctl.h>
#include <sys/mount.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <net/if.h>
#include <unistd.h>

#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/seccomp.h>

// ---------------------------------------------------------------------------
// arch detection for seccomp
// ---------------------------------------------------------------------------
#if defined(__x86_64__)
#define AUDIT_NATIVE AUDIT_ARCH_X86_64
#elif defined(__aarch64__)
#define AUDIT_NATIVE AUDIT_ARCH_AARCH64
#elif defined(__i386__)
#define AUDIT_NATIVE AUDIT_ARCH_I386
#elif defined(__riscv) && (__riscv_xlen == 64)
#define AUDIT_NATIVE AUDIT_ARCH_RISCV64
#else
#error "unsupported architecture"
#endif

// ---------------------------------------------------------------------------
// small helpers
// ---------------------------------------------------------------------------
static bool g_verbose = false;

static void log_msg(const char* fmt, ...) {
  if (!g_verbose) return;
  va_list ap;
  va_start(ap, fmt);
  fputs("[sandbox] ", stderr);
  vfprintf(stderr, fmt, ap);
  fputc('\n', stderr);
  va_end(ap);
}

[[noreturn]] static void die(const std::string& what) {
  fprintf(stderr, "[sandbox] error: %s: %s\n", what.c_str(), strerror(errno));
  exit(1);
}

[[noreturn]] static void fail(const std::string& msg) {
  fprintf(stderr, "[sandbox] error: %s\n", msg.c_str());
  exit(2);
}

static bool write_fully(int fd, const void* buf, size_t len) {
  const char* p = static_cast<const char*>(buf);
  while (len > 0) {
    ssize_t n = ::write(fd, p, len);
    if (n < 0) {
      if (errno == EINTR) continue;
      return false;
    }
    p += n;
    len -= static_cast<size_t>(n);
  }
  return true;
}

// open existing file and overwrite its content
static void write_string_file(const std::string& path, const std::string& content) {
  int fd = open(path.c_str(), O_WRONLY | O_CLOEXEC);
  if (fd < 0) die("open " + path);
  if (!write_fully(fd, content.data(), content.size())) die("write " + path);
  close(fd);
}

// create/truncate file and write content
static void put_string_file(const std::string& path, const std::string& content) {
  int fd = open(path.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
  if (fd < 0) die("create " + path);
  if (!write_fully(fd, content.data(), content.size())) die("write " + path);
  close(fd);
}

static void touch_file(const std::string& path) {
  int fd = open(path.c_str(), O_CREAT | O_WRONLY | O_CLOEXEC, 0644);
  if (fd >= 0) close(fd);
}

static void mkdir_p(const std::string& path) {
  for (size_t i = 1; i < path.size(); ++i)
    if (path[i] == '/') (void)mkdir(path.substr(0, i).c_str(), 0755);
  (void)mkdir(path.c_str(), 0755);
}

static void mkdir_parent(const std::string& path) {
  size_t s = path.find_last_of('/');
  if (s != std::string::npos && s > 0) mkdir_p(path.substr(0, s));
}

// src is a symlink  -> recreate the symlink at dst
// src is a directory -> bind-mount it
static void mirror_entry(const std::string& dst, const std::string& src,
                         bool rw, unsigned long extra) {
  struct stat st;
  if (lstat(src.c_str(), &st) != 0) return;
  if (S_ISLNK(st.st_mode)) {
    char buf[4096];
    ssize_t n = readlink(src.c_str(), buf, sizeof(buf) - 1);
    if (n > 0) {
      buf[n] = '\0';
      (void)symlink(buf, dst.c_str());
    }
  } else if (S_ISDIR(st.st_mode)) {
    (void)mkdir(dst.c_str(), 0755);
    unsigned long fl = MS_BIND | MS_REC;
    if (mount(src.c_str(), dst.c_str(), nullptr, fl, nullptr) != 0)
      die("bind " + src + " -> " + dst);
    unsigned long rf = MS_REMOUNT | MS_BIND | MS_REC | extra;
    if (!rw) rf |= MS_RDONLY;
    if (mount(nullptr, dst.c_str(), nullptr, rf, nullptr) != 0)
      die("remount " + dst);
  }
}

static void mount_tmpfs(const std::string& dst, const char* mode, unsigned long extra = 0) {
  std::string opts = std::string("mode=") + mode;
  if (mount("tmpfs", dst.c_str(), "tmpfs", MS_NOSUID | MS_NODEV | extra, opts.c_str()) != 0)
    die("tmpfs " + dst);
}

// ---------------------------------------------------------------------------
// config
// ---------------------------------------------------------------------------
struct Bind {
  std::string src, dst;
  bool rw = true;
};

struct Config {
  std::vector<std::string> cmd;
  std::vector<Bind> binds;
  std::vector<std::string> tmpfses;
  std::string net = "host";       // host | none | user
  std::string gpu = "auto";       // auto | nvidia | dri | none
  std::string hostname = "sandbox";
  std::string home;               // bind this dir as /home/user
  bool seccomp = false;
  bool keep_id = false;
  bool rw_root = false;
  bool verbose = false;
  std::string stage;              // staging dir, created by parent
  // environment captured from the host
  std::string e_path, e_term, e_lang, e_display, e_wayland, e_xdgrt, e_user;
};

// ---------------------------------------------------------------------------
// /dev staging (device files & dirs are bound from the host)
// ---------------------------------------------------------------------------
static void stage_dev(const std::string& root, const std::string& name) {
  std::string src = "/dev/" + name;
  std::string dst = root + "/dev/" + name;
  struct stat st;
  if (lstat(src.c_str(), &st) != 0) return;
  mkdir_parent(dst);
  if (S_ISDIR(st.st_mode)) {
    (void)mkdir(dst.c_str(), 0755);
    unsigned long fl = MS_BIND | MS_REC;
    if (mount(src.c_str(), dst.c_str(), nullptr, fl, nullptr) != 0)
      die("bind " + src);
    if (mount(nullptr, dst.c_str(), nullptr, MS_REMOUNT | MS_BIND | MS_REC, nullptr) != 0)
      die("remount " + dst);
  } else {
    touch_file(dst);
    if (mount(src.c_str(), dst.c_str(), nullptr, MS_BIND, nullptr) != 0)
      die("bind " + src);
    if (mount(nullptr, dst.c_str(), nullptr, MS_REMOUNT | MS_BIND, nullptr) != 0)
      die("remount " + dst);
  }
}

static std::string setup_gpu(const std::string& root, const std::string& requested) {
  std::string mode = requested;
  if (mode == "auto") {
    if (access("/dev/nvidiactl", F_OK) == 0) mode = "nvidia";
    else if (access("/dev/dri", F_OK) == 0) mode = "dri";
    else mode = "none";
  }
  if (mode == "nvidia") {
    if (DIR* d = opendir("/dev")) {
      while (dirent* e = readdir(d)) {
        std::string n = e->d_name;
        if (n.rfind("nvidia", 0) == 0) stage_dev(root, n);
      }
      closedir(d);
    }
    if (access("/dev/dri", F_OK) == 0) stage_dev(root, "dri");
  } else if (mode == "dri") {
    stage_dev(root, "dri");
  }
  log_msg("gpu: %s", mode.c_str());
  return mode;
}

// ---------------------------------------------------------------------------
// network helpers
// ---------------------------------------------------------------------------
static std::string find_in_path(const char* bin) {
  const char* path = getenv("PATH");
  if (!path) return "";
  std::string p = path;
  size_t s = 0;
  while (s <= p.size()) {
    size_t e = p.find(':', s);
    if (e == std::string::npos) e = p.size();
    std::string dir = p.substr(s, e - s);
    if (!dir.empty()) {
      std::string full = dir + "/" + bin;
      if (access(full.c_str(), X_OK) == 0) return full;
    }
    s = e + 1;
  }
  return "";
}

static void bring_up_loopback() {
  int fd = socket(AF_INET, SOCK_DGRAM, 0);
  if (fd < 0) return;
  struct ifreq ifr;
  memset(&ifr, 0, sizeof(ifr));
  strncpy(ifr.ifr_name, "lo", IFNAMSIZ - 1);
  if (ioctl(fd, SIOCGIFFLAGS, &ifr) == 0) {
    ifr.ifr_flags |= IFF_UP | IFF_RUNNING;
    if (ioctl(fd, SIOCSIFFLAGS, &ifr) != 0)
      log_msg("could not bring up lo: %s", strerror(errno));
  }
  close(fd);
}

// Fork the slirp4netns helper; it creates+configures tap0 inside the child's
// netns and writes one byte to fd 3 when ready. Returns helper pid or -1.
static pid_t launch_slirp(pid_t target, int ready_wr) {
  pid_t p = fork();
  if (p != 0) return p;
  // helper child
  if (ready_wr != 3) {
    dup2(ready_wr, 3);
    close(ready_wr);
  }
  fcntl(3, F_SETFD, 0);  // keep across exec
  char pidstr[32];
  snprintf(pidstr, sizeof(pidstr), "%d", (int)target);
  execlp("slirp4netns", "slirp4netns",
         "--configure", "--disable-host-loopback", "--mtu", "65520",
         "--ready-fd", "3", pidstr, "tap0", (char*)nullptr);
  (void)!write(3, "F", 1);  // exec failed
  _exit(127);
}

// ---------------------------------------------------------------------------
// seccomp-bpf blocklist (defense in depth; opt-in via --seccomp)
// ---------------------------------------------------------------------------
static void install_seccomp() {
  std::vector<uint32_t> blocked;
  auto add = [&](long n) { blocked.push_back((uint32_t)n); };

#ifdef SYS_kexec_load
  add(SYS_kexec_load);
#endif
#ifdef SYS_kexec_file_load
  add(SYS_kexec_file_load);
#endif
  add(SYS_reboot);
  add(SYS_swapon);
  add(SYS_swapoff);
#ifdef SYS_init_module
  add(SYS_init_module);
#endif
#ifdef SYS_finit_module
  add(SYS_finit_module);
#endif
#ifdef SYS_delete_module
  add(SYS_delete_module);
#endif
#ifdef SYS_create_module
  add(SYS_create_module);
#endif
#ifdef SYS_modify_ldt
  add(SYS_modify_ldt);
#endif
#ifdef SYS_iopl
  add(SYS_iopl);
#endif
#ifdef SYS_ioperm
  add(SYS_ioperm);
#endif
  add(SYS_ptrace);
  add(SYS_bpf);

  // Only the native ABI. The blocked numbers below are NATIVE syscall numbers: a 32-bit (i386) call uses a
  // different table (i386 ptrace = 26, x86_64 ptrace = 101), so allowing AUDIT_ARCH_I386 here let every
  // blocked call through via int 0x80. x32 calls (nr | 0x40000000) are refused below for the same reason.
  std::vector<uint32_t> archs;
  archs.push_back(AUDIT_NATIVE);

  // Layout:
  //   [0]      LD arch
  //   [1..A]   JEQ arch_i -> load_nr ; fall through -> RET ERRNO (bad arch)
  //   [A+1]    RET ERRNO
  //   [A+2]    LD syscall nr
  //   [A+3..]  JEQ blocked_i -> RET ERRNO
  //            RET ALLOW
  //            RET ERRNO
  size_t A = archs.size(), N = blocked.size();
  size_t load_nr = A + 2;
  size_t ret_allow = load_nr + 1 + N;
  size_t ret_errno = ret_allow + 1;

  std::vector<struct sock_filter> f;
  f.push_back(BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, arch)));
  for (size_t i = 0; i < A; ++i)
    f.push_back(BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, archs[i],
                         (uint8_t)(load_nr - i - 2), 0));
  f.push_back(BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EPERM));
  f.push_back(BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr)));
#if defined(__x86_64__)
  f.push_back(BPF_JUMP(BPF_JMP | BPF_JGE | BPF_K, 0x40000000u, (uint8_t)(N + 1), 0));  // x32 -> ERRNO
#endif
  for (size_t i = 0; i < N; ++i)
    f.push_back(BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, blocked[i],
                         (uint8_t)(ret_errno - load_nr - 2 - i), 0));
  f.push_back(BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW));
  f.push_back(BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EPERM));

  if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) die("prctl(NO_NEW_PRIVS)");
  struct sock_fprog prog;
  prog.len = (unsigned short)f.size();
  prog.filter = f.data();
  if (prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &prog) != 0) die("install seccomp");
  log_msg("seccomp: %zu syscalls blocked", N);
}

// ---------------------------------------------------------------------------
// the sandboxed child (init of the new PID namespace)
// ---------------------------------------------------------------------------
static int child_main(const Config& cfg, uid_t ouid, gid_t ogid,
                      int ctl_fd, int ready_fd) {
  // Private mount namespace so pivot_root does not affect the parent.
  if (unshare(CLONE_NEWNS) != 0) die("unshare(CLONE_NEWNS)");
  if (mount(nullptr, "/", nullptr, MS_REC | MS_PRIVATE, nullptr) != 0)
    die("make / private");

  (void)setsid();
  if (sethostname(cfg.hostname.c_str(), cfg.hostname.size()) != 0)
    log_msg("sethostname: %s", strerror(errno));
  umask(022);

  // What network mode did the parent manage to set up?
  char mode = 'n';
  if (ctl_fd >= 0) {
    char b = 0;
    if (read(ctl_fd, &b, 1) == 1) mode = b;
    close(ctl_fd);
  }

  uid_t uid = cfg.keep_id ? ouid : 0;
  gid_t gid = cfg.keep_id ? ogid : 0;
  const std::string root = cfg.stage + "/root";

  // --- fresh root ----------------------------------------------------------
  mount_tmpfs(root, "0755");
  for (const char* d : {"proc", "sys", "dev", "tmp", "run", "var",
                        "home", "root", "etc", "usr", "opt"})
    (void)mkdir((root + "/" + d).c_str(), 0755);

  // Read-only host system tree (contains all userspace libs, incl. GPU ones).
  const unsigned long SYSFL = MS_NOSUID | MS_NODEV;
  mirror_entry(root + "/usr", "/usr", cfg.rw_root, SYSFL);
  mirror_entry(root + "/etc", "/etc", false, SYSFL);
  mirror_entry(root + "/opt", "/opt", cfg.rw_root, SYSFL);
  for (const char* n : {"bin", "sbin", "lib", "lib64"})  // dirs or usr-merge symlinks
    mirror_entry(root + "/" + n, std::string("/") + n, cfg.rw_root, SYSFL);

  // Private overlays.
  mount_tmpfs(root + "/tmp", "1777");
  mount_tmpfs(root + "/run", "0755");
  mount_tmpfs(root + "/var", "0755");
  mkdir_p(root + "/var/tmp");
  (void)chmod((root + "/var/tmp").c_str(), 01777);
  for (const char* d : {"log", "spool", "lib"}) (void)mkdir((root + "/var/" + d).c_str(), 0755);
  mount_tmpfs(root + "/sys", "0555", MS_RDONLY);  // empty read-only /sys

  // --- /dev -----------------------------------------------------------------
  mount_tmpfs(root + "/dev", "0755");
  (void)mkdir((root + "/dev/pts").c_str(), 0755);
  (void)mkdir((root + "/dev/shm").c_str(), 01777);
  mount_tmpfs(root + "/dev/shm", "1777");
  for (const char* dn : {"null", "zero", "full", "random", "urandom", "tty"})
    stage_dev(root, dn);

  std::string gpu_mode = setup_gpu(root, cfg.gpu);

  (void)symlink("/proc/self/fd", (root + "/dev/fd").c_str());
  (void)symlink("/proc/self/fd/0", (root + "/dev/stdin").c_str());
  (void)symlink("/proc/self/fd/1", (root + "/dev/stdout").c_str());
  (void)symlink("/proc/self/fd/2", (root + "/dev/stderr").c_str());
  (void)symlink("pts/ptmx", (root + "/dev/ptmx").c_str());

  if (mount("proc", (root + "/proc").c_str(), "proc",
            MS_NOEXEC | MS_NOSUID | MS_NODEV, nullptr) != 0)
    die("mount /proc");
  if (mount("devpts", (root + "/dev/pts").c_str(), "devpts",
            MS_NOSUID | MS_NOEXEC, "newinstance,ptmxmode=0666,mode=0620") != 0)
    log_msg("devpts: %s", strerror(errno));

  // --- home ------------------------------------------------------------------
  (void)mkdir((root + "/home/user").c_str(), 0755);
  if (cfg.home.empty()) {
    mount_tmpfs(root + "/home", "0755");
    (void)mkdir((root + "/home/user").c_str(), 0755);
  } else {
    mirror_entry(root + "/home/user", cfg.home, true, 0);  // handled below via bind
    // mirror_entry only handles dirs/symlinks; ensure plain dir bind:
    struct stat st;
    if (lstat(cfg.home.c_str(), &st) == 0 && S_ISDIR(st.st_mode)) {
      if (mount(cfg.home.c_str(), (root + "/home/user").c_str(), nullptr,
                MS_BIND | MS_REC, nullptr) != 0)
        die("bind home");
      if (mount(nullptr, (root + "/home/user").c_str(), nullptr,
                MS_REMOUNT | MS_BIND | MS_REC | MS_NOSUID, nullptr) != 0)
        die("remount home");
    }
  }
  (void)chown((root + "/home/user").c_str(), uid, gid);

  // --- user binds & extra tmpfs ---------------------------------------------
  for (const Bind& b : cfg.binds) {
    struct stat st;
    if (lstat(b.src.c_str(), &st) != 0) die("bind source: " + b.src);
    std::string dst = root + b.dst;
    mkdir_parent(dst);
    if (S_ISDIR(st.st_mode)) mkdir_p(dst); else touch_file(dst);
    unsigned long fl = MS_BIND | MS_REC;
    if (mount(b.src.c_str(), dst.c_str(), nullptr, fl, nullptr) != 0)
      die("bind " + b.src + " -> " + b.dst);
    unsigned long rf = MS_REMOUNT | MS_BIND | MS_REC | MS_NOSUID;
    if (!b.rw) rf |= MS_RDONLY;
    if (mount(nullptr, dst.c_str(), nullptr, rf, nullptr) != 0)
      die("remount " + b.dst);
  }
  for (const std::string& t : cfg.tmpfses) {
    mkdir_p(root + t);
    mount_tmpfs(root + t, "1777");
  }

  // --- resolv.conf override for userspace networking -------------------------
  if (mode == 's') {
    std::string target = "/etc/resolv.conf";
    struct stat st;
    if (lstat("/etc/resolv.conf", &st) == 0 && S_ISLNK(st.st_mode)) {
      char buf[4096];
      ssize_t n = readlink("/etc/resolv.conf", buf, sizeof(buf) - 1);
      if (n > 0) {
        buf[n] = '\0';
        std::string t = buf;
        if (!t.empty() && t[0] != '/') t = "/etc/" + t;
        // crude collapse of "/../"
        for (;;) {
          size_t p = t.find("/../");
          if (p == std::string::npos) break;
          if (p == 0) { t = t.substr(3); continue; }
          size_t q = t.rfind('/', p - 1);
          if (q == std::string::npos) q = 0;
          t.erase(q, p - q + 3);
        }
        if (!t.empty() && t[0] == '/') target = t;  // writable path (e.g. /run/...)
      }
    }
    if (target == "/etc/resolv.conf") {
      put_string_file(root + "/tmp/.resolv.conf", "nameserver 10.0.2.2\n");
      touch_file(root + "/etc/resolv.conf");  // exists via /etc bind; harmless if not
      std::string dstf = root + "/etc/resolv.conf";
      if (mount((root + "/tmp/.resolv.conf").c_str(), dstf.c_str(), nullptr,
                MS_BIND, nullptr) == 0)
        (void)mount(nullptr, dstf.c_str(), nullptr,
                    MS_REMOUNT | MS_BIND | MS_RDONLY, nullptr);
      else log_msg("resolv.conf bind: %s", strerror(errno));
    } else {
      std::string dstf = root + target;
      mkdir_parent(dstf);
      put_string_file(dstf, "nameserver 10.0.2.2\n");  // /etc symlink resolves here
    }
  }

  // --- GUI conveniences -------------------------------------------------------
  if (!cfg.e_display.empty() && access("/tmp/.X11-unix", F_OK) == 0) {
    (void)mkdir((root + "/tmp/.X11-unix").c_str(), 01777);
    if (mount("/tmp/.X11-unix", (root + "/tmp/.X11-unix").c_str(), nullptr,
              MS_BIND | MS_REC, nullptr) == 0)
      (void)mount(nullptr, (root + "/tmp/.X11-unix").c_str(), nullptr,
                  MS_REMOUNT | MS_BIND | MS_REC | MS_NOSUID, nullptr);
  }
  if (!cfg.e_xdgrt.empty() && cfg.e_xdgrt[0] == '/' &&
      access(cfg.e_xdgrt.c_str(), F_OK) == 0) {
    std::string dst = root + cfg.e_xdgrt;
    mkdir_p(dst);
    if (mount(cfg.e_xdgrt.c_str(), dst.c_str(), nullptr, MS_BIND | MS_REC, nullptr) == 0)
      (void)mount(nullptr, dst.c_str(), nullptr,
                  MS_REMOUNT | MS_BIND | MS_REC | MS_NOSUID, nullptr);
  }

  // --- pivot_root --------------------------------------------------------------
  if (chdir(root.c_str()) != 0) die("chdir newroot");
  if (mkdir(".old_root", 0700) != 0) die("mkdir .old_root");
  if (syscall(SYS_pivot_root, ".", ".old_root") != 0) die("pivot_root");
  if (chdir("/") != 0) die("chdir /");
  if (umount2("/.old_root", MNT_DETACH) != 0) die("umount old root");
  (void)rmdir("/.old_root");

  if (cfg.net != "host") bring_up_loopback();

  // --- environment ---------------------------------------------------------------
  clearenv();
  setenv("PATH", cfg.e_path.c_str(), 1);
  setenv("HOME", "/home/user", 1);
  setenv("USER", cfg.e_user.c_str(), 1);
  setenv("LOGNAME", cfg.e_user.c_str(), 1);
  setenv("SHELL", "/bin/sh", 1);
  setenv("container", "sandbox", 1);
  if (!cfg.e_term.empty()) setenv("TERM", cfg.e_term.c_str(), 1);
  if (!cfg.e_lang.empty()) setenv("LANG", cfg.e_lang.c_str(), 1);
  if (!cfg.e_display.empty()) setenv("DISPLAY", cfg.e_display.c_str(), 1);
  if (!cfg.e_wayland.empty()) setenv("WAYLAND_DISPLAY", cfg.e_wayland.c_str(), 1);
  if (!cfg.e_xdgrt.empty()) setenv("XDG_RUNTIME_DIR", cfg.e_xdgrt.c_str(), 1);
  if (gpu_mode == "nvidia") {
    setenv("NVIDIA_VISIBLE_DEVICES", "all", 1);
    setenv("NVIDIA_DRIVER_CAPABILITIES", "compute,utility,graphics", 1);
  }

  if (chdir("/home/user") != 0) (void)chdir("/");

  if (cfg.seccomp) install_seccomp();

  // Wait until the userspace network is actually configured.
  if (ready_fd >= 0) {
    char b = 0;
    ssize_t r = read(ready_fd, &b, 1);
    close(ready_fd);
    if (r != 1 || b == 'F')
      fprintf(stderr, "[sandbox] warning: userspace networking did not come up\n");
  }

  std::vector<char*> av;
  av.reserve(cfg.cmd.size() + 1);
  for (const std::string& s : cfg.cmd) av.push_back(const_cast<char*>(s.c_str()));
  av.push_back(nullptr);
  execvp(av[0], av.data());
  fprintf(stderr, "[sandbox] exec %s: %s\n", av[0], strerror(errno));
  return 127;
}

// ---------------------------------------------------------------------------
static pid_t g_child = -1, g_helper = -1;
static void forward_signal(int sig) {
  if (g_child > 0) kill(g_child, sig);
}

static void parse_bind(const char* spec, Config& cfg) {
  std::string s = spec;
  Bind b;
  size_t c1 = s.find(':');
  if (c1 == std::string::npos) {
    b.src = b.dst = s;
  } else {
    b.src = s.substr(0, c1);
    size_t c2 = s.find(':', c1 + 1);
    if (c2 == std::string::npos) {
      b.dst = s.substr(c1 + 1);
    } else {
      b.dst = s.substr(c1 + 1, c2 - c1 - 1);
      if (s.substr(c2 + 1) == "ro") b.rw = false;
    }
  }
  if (b.src.empty() || b.dst.empty()) fail("bad --bind spec: " + s);
  if (b.dst[0] != '/') b.dst = "/" + b.dst;
  cfg.binds.push_back(b);
}

static void usage(FILE* f) {
  fputs(
    "sandbox - single-file rootless Linux sandbox\n"
    "\n"
    "usage: sandbox [options] [--] COMMAND [args...]\n"
    "       (no COMMAND -> $SHELL or /bin/sh)\n"
    "\n"
    "options:\n"
    "  --bind SRC[:DST[:ro]]    bind host path into the sandbox (default rw)\n"
    "  --tmpfs DST              mount a fresh tmpfs at DST\n"
    "  --home DIR               mount DIR as /home/user (default: private tmpfs)\n"
    "  --net host|none|user     host: share host network (default)\n"
    "                           none: isolated, loopback only\n"
    "                           user: isolated + slirp4netns userspace networking\n"
    "  --gpu auto|nvidia|dri|none   GPU device passthrough (default auto)\n"
    "  --seccomp                enable seccomp-bpf syscall blocklist\n"
    "  --keep-id                map your own uid/gid instead of root inside\n"
    "  --rw                     mount base system dirs read-write (default ro)\n"
    "  --hostname NAME          UTS hostname (default: sandbox)\n"
    "  -v, --verbose            log setup steps\n"
    "  -h, --help               this help\n"
    "\n"
    "examples:\n"
    "  sandbox --seccomp -- /bin/sh\n"
    "  sandbox --net user -- curl -sS https://example.com\n"
    "  sandbox --gpu auto --bind \"$PWD\":/work -- /bin/sh -c 'cd /work && make'\n"
    "  sandbox --net user --gpu nvidia -- nvidia-smi\n",
    f);
}

// ---------------------------------------------------------------------------
int main(int argc, char** argv) {
  Config cfg;

  int i = 1;
  for (; i < argc; ++i) {
    std::string a = argv[i];
    auto next = [&](const char* opt) -> const char* {
      if (i + 1 >= argc) fail(std::string(opt) + " needs an argument");
      return argv[++i];
    };
    if (a == "--") { ++i; break; }
    else if (a == "-h" || a == "--help") { usage(stdout); return 0; }
    else if (a == "-v" || a == "--verbose") cfg.verbose = true;
    else if (a == "--seccomp") cfg.seccomp = true;
    else if (a == "--keep-id") cfg.keep_id = true;
    else if (a == "--rw") cfg.rw_root = true;
    else if (a == "--bind") parse_bind(next("--bind"), cfg);
    else if (a == "--tmpfs") cfg.tmpfses.push_back(next("--tmpfs"));
    else if (a == "--home") cfg.home = next("--home");
    else if (a == "--net") cfg.net = next("--net");
    else if (a == "--gpu") cfg.gpu = next("--gpu");
    else if (a == "--hostname") cfg.hostname = next("--hostname");
    else if (!a.empty() && a[0] == '-') { usage(stderr); fail("unknown option: " + a); }
    else break;
  }
  for (; i < argc; ++i) cfg.cmd.push_back(argv[i]);
  if (cfg.cmd.empty()) {
    const char* sh = getenv("SHELL");
    cfg.cmd.push_back((sh && *sh) ? sh : "/bin/sh");
  }
  if (cfg.net != "host" && cfg.net != "none" && cfg.net != "user")
    fail("--net must be host|none|user");
  if (cfg.gpu != "auto" && cfg.gpu != "nvidia" && cfg.gpu != "dri" && cfg.gpu != "none")
    fail("--gpu must be auto|nvidia|dri|none");

  g_verbose = cfg.verbose;

  auto envq = [](const char* k) {
    const char* v = getenv(k);
    return v ? std::string(v) : std::string();
  };
  cfg.e_path = envq("PATH");
  if (cfg.e_path.empty()) cfg.e_path = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";
  cfg.e_term = envq("TERM");
  cfg.e_lang = envq("LANG");
  cfg.e_display = envq("DISPLAY");
  cfg.e_wayland = envq("WAYLAND_DISPLAY");
  cfg.e_xdgrt = envq("XDG_RUNTIME_DIR");
  cfg.e_user = envq("USER");
  if (cfg.e_user.empty()) cfg.e_user = cfg.keep_id ? "user" : "root";

  // Validate bind sources while errors are still easy to report.
  for (const Bind& b : cfg.binds)
    { struct stat st; if (lstat(b.src.c_str(), &st) != 0) fail("bind source missing: " + b.src); }
  struct stat home_st;
  if (!cfg.home.empty() && lstat(cfg.home.c_str(), &home_st) != 0)
    fail("--home missing: " + cfg.home);

  uid_t ouid = getuid();
  gid_t ogid = getgid();

  // Staging directory on the host /tmp (parent cleans it up later).
  char tmpl[] = "/tmp/.sandbox-XXXXXX";
  if (!mkdtemp(tmpl)) die("mkdtemp");
  cfg.stage = tmpl;
  if (mkdir((cfg.stage + "/root").c_str(), 0755) != 0) die("mkdir stage/root");

  // Enter namespaces. CLONE_NEWPID takes effect for children (the sandbox init).
  int flags = CLONE_NEWUSER | CLONE_NEWPID | CLONE_NEWUTS | CLONE_NEWIPC;
  if (cfg.net != "host") flags |= CLONE_NEWNET;
  if (unshare(flags) != 0) {
    fprintf(stderr,
            "[sandbox] unshare failed: %s\n"
            "hint: user namespaces must be enabled for unprivileged users\n"
            "      (kernel.unprivileged_userns_clone=1, AppArmor/Ubuntu userns rules, ...)\n",
            strerror(errno));
    return 1;
  }

  // Map exactly one uid/gid pair; deny setgroups first (required for gid_map).
  write_string_file("/proc/self/setgroups", "deny");
  char map[64];
  snprintf(map, sizeof(map), "%u %u 1", cfg.keep_id ? ouid : 0u, ouid);
  write_string_file("/proc/self/uid_map", map);
  snprintf(map, sizeof(map), "%u %u 1", cfg.keep_id ? ogid : 0u, ogid);
  write_string_file("/proc/self/gid_map", map);

  bool slirp_ok = false;
  if (cfg.net == "user") {
    slirp_ok = !find_in_path("slirp4netns").empty();
    if (!slirp_ok)
      fprintf(stderr, "[sandbox] warning: slirp4netns not found; "
                      "--net=user falls back to loopback-only\n");
  }

  int ctl[2] = {-1, -1};
  int ready[2] = {-1, -1};
  if (pipe2(ctl, O_CLOEXEC) != 0) die("pipe");
  if (cfg.net == "user" && slirp_ok && pipe2(ready, O_CLOEXEC) != 0) die("pipe");

  pid_t child = fork();
  if (child < 0) die("fork");
  if (child == 0) {
    close(ctl[1]);
    int rfd = -1;
    if (ready[0] >= 0) {
      close(ready[1]);
      rfd = ready[0];
    }
    _exit(child_main(cfg, ouid, ogid, ctl[0], rfd));
  }
  close(ctl[0]);
  if (ready[0] >= 0) close(ready[0]);

  pid_t helper = -1;
  if (cfg.net == "user" && slirp_ok) helper = launch_slirp(child, ready[1]);
  if (ready[1] >= 0) close(ready[1]);
  if (cfg.net == "user" && slirp_ok && helper < 0)
    fprintf(stderr, "[sandbox] warning: could not fork slirp4netns helper\n");

  char mode = (cfg.net == "user" && helper > 0) ? 's' : 'n';
  signal(SIGPIPE, SIG_IGN);
  (void)!write(ctl[1], &mode, 1);
  close(ctl[1]);

  g_child = child;
  g_helper = helper;
  struct sigaction sa;
  memset(&sa, 0, sizeof(sa));
  sa.sa_handler = forward_signal;
  sigemptyset(&sa.sa_mask);
  sigaction(SIGINT, &sa, nullptr);
  sigaction(SIGTERM, &sa, nullptr);
  sigaction(SIGHUP, &sa, nullptr);
  sigaction(SIGQUIT, &sa, nullptr);

  int status = 0;
  while (waitpid(child, &status, 0) < 0 && errno == EINTR) {}

  if (helper > 0) {
    kill(helper, SIGTERM);
    waitpid(helper, nullptr, 0);
  }

  // Best-effort cleanup of the staging dir (mounts lived in the child's ns).
  (void)rmdir((cfg.stage + "/root").c_str());
  (void)rmdir(cfg.stage.c_str());

  if (WIFEXITED(status)) return WEXITSTATUS(status);
  if (WIFSIGNALED(status)) return 128 + WTERMSIG(status);
  return 1;
}