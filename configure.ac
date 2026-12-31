AC_PREREQ([2.69])

m4_define([PHANTUN_VERSION], m4_esyscmd([sed -n 's/^PACKAGE_VERSION="\(.*\)"/\1/p' dkms.conf | tr -d '\n']))

AC_INIT([phantun], PHANTUN_VERSION, [bjin@protonmail.com], [phantun], [https://github.com/bjin/phantun-dkms/])
AC_CONFIG_HEADERS([config.h])

AC_ARG_WITH([kernel],
  [AS_HELP_STRING([--with-kernel=DIR], [Kernel build directory])],
  [KDIR="$withval"],
  [
    KVER=`uname -r`
    KDIR=
    for d in \
      "/lib/modules/$KVER/build" \
      "/run/booted-system/kernel-modules/lib/modules/$KVER/build" \
      "/run/current-system/kernel-modules/lib/modules/$KVER/build"
    do
      if test -d "$d"; then
        KDIR="$d"
        break
      fi
    done
  ]
)

AS_IF([test -z "$KDIR"], [
  AC_MSG_ERROR([could not find a kernel build directory; use --with-kernel=DIR])
])

AS_IF([test ! -d "$KDIR"], [
  AC_MSG_ERROR([kernel build directory does not exist: $KDIR])
])


AC_CONFIG_SRCDIR([src/phantun_main.c])

AC_CACHE_CHECK([for timer_container_of], [ac_cv_have_timer_container_of], [
  conftest_dir="$ac_pwd/conftest-kbuild-$$"

  rm -rf "$conftest_dir" ||
    AC_MSG_FAILURE([failed to remove $conftest_dir])
  mkdir -p "$conftest_dir" ||
    AC_MSG_FAILURE([failed to create $conftest_dir])

  trap 'rm -rf "$conftest_dir"' 0 1 2 15

  cat >"$conftest_dir/Makefile" <<'EOF'
obj-m := conftest.o
EOF

  cat >"$conftest_dir/conftest.c" <<'EOF'
#include <linux/timer.h>
#include <linux/module.h>

struct conftest_timer_owner {
    struct timer_list timer;
};

static int conftest_timer_container_of(void)
{
    struct timer_list *t = NULL;
    struct conftest_timer_owner *owner = timer_container_of(owner, t, timer);

    return owner != NULL;
}

module_init(conftest_timer_container_of);
MODULE_LICENSE("GPL");
EOF

  if ${MAKE-make} -C "$KDIR" M="$conftest_dir" modules \
      >"$conftest_dir/build.log" 2>&1; then
    ac_cv_have_timer_container_of=yes
  else
    cat "$conftest_dir/build.log" >&5
    ac_cv_have_timer_container_of=no
  fi

  rm -rf "$conftest_dir"
  trap - 0 1 2 15
])

AS_IF([test "x$ac_cv_have_timer_container_of" = xyes], [
  AC_DEFINE([HAVE_TIMER_CONTAINER_OF], [1],
            [Define to 1 if timer_container_of is available])
])

AC_CACHE_CHECK([for timer_shutdown_sync], [ac_cv_have_timer_shutdown_sync], [
  conftest_dir="$ac_pwd/conftest-kbuild-$$"

  rm -rf "$conftest_dir" ||
    AC_MSG_FAILURE([failed to remove $conftest_dir])
  mkdir -p "$conftest_dir" ||
    AC_MSG_FAILURE([failed to create $conftest_dir])

  trap 'rm -rf "$conftest_dir"' 0 1 2 15

  cat >"$conftest_dir/Makefile" <<'EOF'
obj-m := conftest.o
EOF

  cat >"$conftest_dir/conftest.c" <<'EOF'
#include <linux/timer.h>
#include <linux/module.h>

static int conftest_timer_shutdown_sync(void)
{
    struct timer_list *timer = NULL;

    return timer_shutdown_sync(timer);
}

module_init(conftest_timer_shutdown_sync);
MODULE_LICENSE("GPL");
EOF

  if ${MAKE-make} -C "$KDIR" M="$conftest_dir" modules \
      >"$conftest_dir/build.log" 2>&1; then
    ac_cv_have_timer_shutdown_sync=yes
  else
    cat "$conftest_dir/build.log" >&5
    ac_cv_have_timer_shutdown_sync=no
  fi

  rm -rf "$conftest_dir"
  trap - 0 1 2 15
])

AS_IF([test "x$ac_cv_have_timer_shutdown_sync" = xyes], [
  AC_DEFINE([HAVE_TIMER_SHUTDOWN_SYNC], [1],
            [Define to 1 if timer_shutdown_sync is available])
])

AC_CACHE_CHECK([for timer_delete], [ac_cv_have_timer_delete], [
  conftest_dir="$ac_pwd/conftest-kbuild-$$"

  rm -rf "$conftest_dir" ||
    AC_MSG_FAILURE([failed to remove $conftest_dir])
  mkdir -p "$conftest_dir" ||
    AC_MSG_FAILURE([failed to create $conftest_dir])

  trap 'rm -rf "$conftest_dir"' 0 1 2 15

  cat >"$conftest_dir/Makefile" <<'EOF'
obj-m := conftest.o
EOF

  cat >"$conftest_dir/conftest.c" <<'EOF'
#include <linux/timer.h>
#include <linux/module.h>

static int conftest_timer_delete(void)
{
    struct timer_list *timer = NULL;

    return timer_delete(timer);
}

module_init(conftest_timer_delete);
MODULE_LICENSE("GPL");
EOF

  if ${MAKE-make} -C "$KDIR" M="$conftest_dir" modules \
      >"$conftest_dir/build.log" 2>&1; then
    ac_cv_have_timer_delete=yes
  else
    cat "$conftest_dir/build.log" >&5
    ac_cv_have_timer_delete=no
  fi

  rm -rf "$conftest_dir"
  trap - 0 1 2 15
])

AS_IF([test "x$ac_cv_have_timer_delete" = xyes], [
  AC_DEFINE([HAVE_TIMER_DELETE], [1],
            [Define to 1 if timer_delete is available])
])

AC_CACHE_CHECK([whether kernel_bind takes struct sockaddr_unsized], [ac_cv_have_kernel_bind_sockaddr_unsized], [
  conftest_dir="$ac_pwd/conftest-kbuild-$$"

  rm -rf "$conftest_dir" ||
    AC_MSG_FAILURE([failed to remove $conftest_dir])
  mkdir -p "$conftest_dir" ||
    AC_MSG_FAILURE([failed to create $conftest_dir])

  trap 'rm -rf "$conftest_dir"' 0 1 2 15

  cat >"$conftest_dir/Makefile" <<'EOF'
obj-m := conftest.o
EOF

  cat >"$conftest_dir/conftest.c" <<'EOF'
#include <linux/module.h>
#include <linux/net.h>

static int conftest_kernel_bind_sockaddr_unsized(void)
{
    struct socket *sock = NULL;
    struct sockaddr_unsized *addr = NULL;

    return kernel_bind(sock, addr, 0);
}

module_init(conftest_kernel_bind_sockaddr_unsized);
MODULE_LICENSE("GPL");
EOF

  if ${MAKE-make} -C "$KDIR" M="$conftest_dir" modules \
      >"$conftest_dir/build.log" 2>&1; then
    ac_cv_have_kernel_bind_sockaddr_unsized=yes
  else
    cat "$conftest_dir/build.log" >&5
    ac_cv_have_kernel_bind_sockaddr_unsized=no
  fi

  rm -rf "$conftest_dir"
  trap - 0 1 2 15
])

AS_IF([test "x$ac_cv_have_kernel_bind_sockaddr_unsized" = xyes], [
  AC_DEFINE(
    [HAVE_KERNEL_BIND_SOCKADDR_UNSIZED], [1],
    [Define to 1 if kernel_bind takes struct sockaddr_unsized]
  )
])

AC_CACHE_CHECK([whether kernel_bind takes struct sockaddr], [ac_cv_have_kernel_bind_sockaddr], [
  conftest_dir="$ac_pwd/conftest-kbuild-$$"

  rm -rf "$conftest_dir" ||
    AC_MSG_FAILURE([failed to remove $conftest_dir])
  mkdir -p "$conftest_dir" ||
    AC_MSG_FAILURE([failed to create $conftest_dir])

  trap 'rm -rf "$conftest_dir"' 0 1 2 15

  cat >"$conftest_dir/Makefile" <<'EOF'
obj-m := conftest.o
EOF

  cat >"$conftest_dir/conftest.c" <<'EOF'
#include <linux/module.h>
#include <linux/net.h>

static int conftest_kernel_bind_sockaddr(void)
{
    struct socket *sock = NULL;
    struct sockaddr *addr = NULL;

    return kernel_bind(sock, addr, 0);
}

module_init(conftest_kernel_bind_sockaddr);
MODULE_LICENSE("GPL");
EOF

  if ${MAKE-make} -C "$KDIR" M="$conftest_dir" modules \
      >"$conftest_dir/build.log" 2>&1; then
    ac_cv_have_kernel_bind_sockaddr=yes
  else
    cat "$conftest_dir/build.log" >&5
    ac_cv_have_kernel_bind_sockaddr=no
  fi

  rm -rf "$conftest_dir"
  trap - 0 1 2 15
])

AS_IF([test "x$ac_cv_have_kernel_bind_sockaddr" = xyes], [
  AC_DEFINE(
    [HAVE_KERNEL_BIND_SOCKADDR], [1],
    [Define to 1 if kernel_bind takes struct sockaddr]
  )
])

AS_IF([test "x$ac_cv_have_kernel_bind_sockaddr_unsized" = xno && test "x$ac_cv_have_kernel_bind_sockaddr" = xno], [
  AC_MSG_ERROR([kernel does not have a supported kernel_bind interface])
])


AC_CACHE_CHECK([whether base64_decode takes 5 arguments], [ac_cv_have_base64_decode_5args], [
  conftest_dir="$ac_pwd/conftest-kbuild-$$"

  rm -rf "$conftest_dir" ||
    AC_MSG_FAILURE([failed to remove $conftest_dir])
  mkdir -p "$conftest_dir" ||
    AC_MSG_FAILURE([failed to create $conftest_dir])

  trap 'rm -rf "$conftest_dir"' 0 1 2 15

  cat >"$conftest_dir/Makefile" <<'EOF'
obj-m := conftest.o
EOF

  cat >"$conftest_dir/conftest.c" <<'EOF'
#include <linux/module.h>
#include <linux/base64.h>

static int conftest_base64_5args(void)
{
    u8 *dst = NULL;
    return base64_decode("YWJj", 4, dst, true, BASE64_STD);
}

module_init(conftest_base64_5args);
MODULE_LICENSE("GPL");
EOF

  if ${MAKE-make} -C "$KDIR" M="$conftest_dir" modules \
      >"$conftest_dir/build.log" 2>&1; then
    ac_cv_have_base64_decode_5args=yes
  else
    cat "$conftest_dir/build.log" >&5
    ac_cv_have_base64_decode_5args=no
  fi

  rm -rf "$conftest_dir"
  trap - 0 1 2 15
])

AS_IF([test "x$ac_cv_have_base64_decode_5args" = xyes], [
  AC_DEFINE(
    [HAVE_BASE64_DECODE_5ARGS], [1],
    [Define to 1 if base64_decode takes 5 arguments]
  )
])

AC_CACHE_CHECK([whether base64_decode takes 3 arguments], [ac_cv_have_base64_decode_3args], [
  conftest_dir="$ac_pwd/conftest-kbuild-$$"

  rm -rf "$conftest_dir" ||
    AC_MSG_FAILURE([failed to remove $conftest_dir])
  mkdir -p "$conftest_dir" ||
    AC_MSG_FAILURE([failed to create $conftest_dir])

  trap 'rm -rf "$conftest_dir"' 0 1 2 15

  cat >"$conftest_dir/Makefile" <<'EOF'
obj-m := conftest.o
EOF

  cat >"$conftest_dir/conftest.c" <<'EOF'
#include <linux/module.h>
#include <linux/base64.h>

static int conftest_base64_3args(void)
{
    u8 *dst = NULL;
    return base64_decode("YWJj", 4, dst);
}

module_init(conftest_base64_3args);
MODULE_LICENSE("GPL");
EOF

  if ${MAKE-make} -C "$KDIR" M="$conftest_dir" modules \
      >"$conftest_dir/build.log" 2>&1; then
    ac_cv_have_base64_decode_3args=yes
  else
    cat "$conftest_dir/build.log" >&5
    ac_cv_have_base64_decode_3args=no
  fi

  rm -rf "$conftest_dir"
  trap - 0 1 2 15
])

AS_IF([test "x$ac_cv_have_base64_decode_3args" = xyes], [
  AC_DEFINE(
    [HAVE_BASE64_DECODE_3ARGS], [1],
    [Define to 1 if base64_decode takes 3 arguments]
  )
])

AC_CACHE_CHECK([for linux/hex.h], [ac_cv_have_linux_hex_h], [
  conftest_dir="$ac_pwd/conftest-kbuild-$$"

  rm -rf "$conftest_dir" ||
    AC_MSG_FAILURE([failed to remove $conftest_dir])
  mkdir -p "$conftest_dir" ||
    AC_MSG_FAILURE([failed to create $conftest_dir])

  trap 'rm -rf "$conftest_dir"' 0 1 2 15

  cat >"$conftest_dir/Makefile" <<'EOF'
obj-m := conftest.o
EOF

  cat >"$conftest_dir/conftest.c" <<'EOF'
#include <linux/module.h>
#include <linux/hex.h>

static int conftest_linux_hex_h(void)
{
    return 0;
}

module_init(conftest_linux_hex_h);
MODULE_LICENSE("GPL");
EOF

  if ${MAKE-make} -C "$KDIR" M="$conftest_dir" modules \
      >"$conftest_dir/build.log" 2>&1; then
    ac_cv_have_linux_hex_h=yes
  else
    cat "$conftest_dir/build.log" >&5
    ac_cv_have_linux_hex_h=no
  fi

  rm -rf "$conftest_dir"
  trap - 0 1 2 15
])

AS_IF([test "x$ac_cv_have_linux_hex_h" = xyes], [
  AC_DEFINE(
    [HAVE_LINUX_HEX_H], [1],
    [Define to 1 if <linux/hex.h> is available]
  )
])
AC_CACHE_CHECK([for net/gso.h], [ac_cv_have_net_gso_h], [
  conftest_dir="$ac_pwd/conftest-kbuild-$$"

  rm -rf "$conftest_dir" ||
    AC_MSG_FAILURE([failed to remove $conftest_dir])
  mkdir -p "$conftest_dir" ||
    AC_MSG_FAILURE([failed to create $conftest_dir])

  trap 'rm -rf "$conftest_dir"' 0 1 2 15

  cat >"$conftest_dir/Makefile" <<'EOF'
obj-m := conftest.o
EOF

  cat >"$conftest_dir/conftest.c" <<'EOF'
#include <linux/module.h>
#include <net/gso.h>

static int conftest_net_gso_h(void)
{
    return 0;
}

module_init(conftest_net_gso_h);
MODULE_LICENSE("GPL");
EOF

  if ${MAKE-make} -C "$KDIR" M="$conftest_dir" modules \
      >"$conftest_dir/build.log" 2>&1; then
    ac_cv_have_net_gso_h=yes
  else
    cat "$conftest_dir/build.log" >&5
    ac_cv_have_net_gso_h=no
  fi

  rm -rf "$conftest_dir"
  trap - 0 1 2 15
])

AS_IF([test "x$ac_cv_have_net_gso_h" = xyes], [
  AC_DEFINE(
    [HAVE_NET_GSO_H], [1],
    [Define to 1 if <net/gso.h> is available]
  )
])

AC_CACHE_CHECK([whether __skb_gso_segment takes 4 arguments], [ac_cv_have_skb_gso_segment_4args], [
  conftest_dir="$ac_pwd/conftest-kbuild-$$"

  rm -rf "$conftest_dir" ||
    AC_MSG_FAILURE([failed to remove $conftest_dir])
  mkdir -p "$conftest_dir" ||
    AC_MSG_FAILURE([failed to create $conftest_dir])

  trap 'rm -rf "$conftest_dir"' 0 1 2 15

  cat >"$conftest_dir/Makefile" <<'EOF'
obj-m := conftest.o
EOF

  cat >"$conftest_dir/conftest.c" <<'EOF'
#include <linux/module.h>
#include <net/gso.h>

static int conftest_skb_gso_segment_4args(void)
{
    struct sk_buff *skb = NULL;

    return __skb_gso_segment(skb, 0, true, 0) != NULL;
}

module_init(conftest_skb_gso_segment_4args);
MODULE_LICENSE("GPL");
EOF

  if ${MAKE-make} -C "$KDIR" M="$conftest_dir" modules \
      >"$conftest_dir/build.log" 2>&1; then
    ac_cv_have_skb_gso_segment_4args=yes
  else
    cat "$conftest_dir/build.log" >&5
    ac_cv_have_skb_gso_segment_4args=no
  fi

  rm -rf "$conftest_dir"
  trap - 0 1 2 15
])

AS_IF([test "x$ac_cv_have_skb_gso_segment_4args" = xyes], [
  AC_DEFINE(
    [HAVE_SKB_GSO_SEGMENT_4ARGS], [1],
    [Define to 1 if __skb_gso_segment takes 4 arguments]
  )
])

AC_CACHE_CHECK([for dst_rt6_info], [ac_cv_have_dst_rt6_info], [
  conftest_dir="$ac_pwd/conftest-kbuild-$$"

  rm -rf "$conftest_dir" ||
    AC_MSG_FAILURE([failed to remove $conftest_dir])
  mkdir -p "$conftest_dir" ||
    AC_MSG_FAILURE([failed to create $conftest_dir])

  trap 'rm -rf "$conftest_dir"' 0 1 2 15

  cat >"$conftest_dir/Makefile" <<'EOF'
obj-m := conftest.o
EOF

  cat >"$conftest_dir/conftest.c" <<'EOF'
#include <linux/module.h>
#include <net/ip6_fib.h>
#include <net/ip6_route.h>

static int conftest_dst_rt6_info(void)
{
    struct dst_entry *dst = NULL;
    const struct rt6_info *rt = dst_rt6_info(dst);

    return rt != NULL;
}

module_init(conftest_dst_rt6_info);
MODULE_LICENSE("GPL");
EOF

  if ${MAKE-make} -C "$KDIR" M="$conftest_dir" modules \
      >"$conftest_dir/build.log" 2>&1; then
    ac_cv_have_dst_rt6_info=yes
  else
    cat "$conftest_dir/build.log" >&5
    ac_cv_have_dst_rt6_info=no
  fi

  rm -rf "$conftest_dir"
  trap - 0 1 2 15
])

AS_IF([test "x$ac_cv_have_dst_rt6_info" = xyes], [
  AC_DEFINE(
    [HAVE_DST_RT6_INFO], [1],
    [Define to 1 if dst_rt6_info is available]
  )
])

AC_CACHE_CHECK([for skb_set_delivery_time], [ac_cv_have_skb_set_delivery_time], [
  conftest_dir="$ac_pwd/conftest-kbuild-$$"

  rm -rf "$conftest_dir" ||
    AC_MSG_FAILURE([failed to remove $conftest_dir])
  mkdir -p "$conftest_dir" ||
    AC_MSG_FAILURE([failed to create $conftest_dir])

  trap 'rm -rf "$conftest_dir"' 0 1 2 15

  cat >"$conftest_dir/Makefile" <<'EOF'
obj-m := conftest.o
EOF

  cat >"$conftest_dir/conftest.c" <<'EOF'
#include <linux/module.h>
#include <linux/skbuff.h>

static int conftest_skb_set_delivery_time(void)
{
    struct sk_buff *skb = NULL;

    skb_set_delivery_time(skb, 0, 0);
    return 0;
}

module_init(conftest_skb_set_delivery_time);
MODULE_LICENSE("GPL");
EOF

  if ${MAKE-make} -C "$KDIR" M="$conftest_dir" modules \
      >"$conftest_dir/build.log" 2>&1; then
    ac_cv_have_skb_set_delivery_time=yes
  else
    cat "$conftest_dir/build.log" >&5
    ac_cv_have_skb_set_delivery_time=no
  fi

  rm -rf "$conftest_dir"
  trap - 0 1 2 15
])

AS_IF([test "x$ac_cv_have_skb_set_delivery_time" = xyes], [
  AC_DEFINE(
    [HAVE_SKB_SET_DELIVERY_TIME], [1],
    [Define to 1 if skb_set_delivery_time is available]
  )
])

AC_CACHE_CHECK([for nf_defrag_ipv4_disable], [ac_cv_have_nf_defrag_ipv4_disable], [
  conftest_dir="$ac_pwd/conftest-kbuild-$$"

  rm -rf "$conftest_dir" ||
    AC_MSG_FAILURE([failed to remove $conftest_dir])
  mkdir -p "$conftest_dir" ||
    AC_MSG_FAILURE([failed to create $conftest_dir])

  trap 'rm -rf "$conftest_dir"' 0 1 2 15

  cat >"$conftest_dir/Makefile" <<'EOF'
obj-m := conftest.o
EOF

  cat >"$conftest_dir/conftest.c" <<'EOF'
#include <linux/module.h>
#include <net/net_namespace.h>
#include <net/netfilter/ipv4/nf_defrag_ipv4.h>

static int conftest_nf_defrag_ipv4_disable(void)
{
    nf_defrag_ipv4_disable(&init_net);
    return 0;
}

module_init(conftest_nf_defrag_ipv4_disable);
MODULE_LICENSE("GPL");
EOF

  if ${MAKE-make} -C "$KDIR" M="$conftest_dir" modules \
      >"$conftest_dir/build.log" 2>&1; then
    ac_cv_have_nf_defrag_ipv4_disable=yes
  else
    cat "$conftest_dir/build.log" >&5
    ac_cv_have_nf_defrag_ipv4_disable=no
  fi

  rm -rf "$conftest_dir"
  trap - 0 1 2 15
])

AS_IF([test "x$ac_cv_have_nf_defrag_ipv4_disable" = xyes], [
  AC_DEFINE(
    [HAVE_NF_DEFRAG_IPV4_DISABLE], [1],
    [Define to 1 if nf_defrag_ipv4_disable is available]
  )
])

AC_CACHE_CHECK([for nf_defrag_ipv6_disable], [ac_cv_have_nf_defrag_ipv6_disable], [
  conftest_dir="$ac_pwd/conftest-kbuild-$$"

  rm -rf "$conftest_dir" ||
    AC_MSG_FAILURE([failed to remove $conftest_dir])
  mkdir -p "$conftest_dir" ||
    AC_MSG_FAILURE([failed to create $conftest_dir])

  trap 'rm -rf "$conftest_dir"' 0 1 2 15

  cat >"$conftest_dir/Makefile" <<'EOF'
obj-m := conftest.o
EOF

  cat >"$conftest_dir/conftest.c" <<'EOF'
#include <linux/module.h>
#include <net/net_namespace.h>
#include <net/netfilter/ipv6/nf_defrag_ipv6.h>

static int conftest_nf_defrag_ipv6_disable(void)
{
    nf_defrag_ipv6_disable(&init_net);
    return 0;
}

module_init(conftest_nf_defrag_ipv6_disable);
MODULE_LICENSE("GPL");
EOF

  if ${MAKE-make} -C "$KDIR" M="$conftest_dir" modules \
      >"$conftest_dir/build.log" 2>&1; then
    ac_cv_have_nf_defrag_ipv6_disable=yes
  else
    cat "$conftest_dir/build.log" >&5
    ac_cv_have_nf_defrag_ipv6_disable=no
  fi

  rm -rf "$conftest_dir"
  trap - 0 1 2 15
])

AS_IF([test "x$ac_cv_have_nf_defrag_ipv6_disable" = xyes], [
  AC_DEFINE(
    [HAVE_NF_DEFRAG_IPV6_DISABLE], [1],
    [Define to 1 if nf_defrag_ipv6_disable is available]
  )
])



AC_OUTPUT
