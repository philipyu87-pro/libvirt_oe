AC_DEFUN([LIBVIRT_DRIVER_ARG_STRATOVIRT], [
  LIBVIRT_ARG_WITH_FEATURE([STRATOVIRT], [QEMU/KVM], [yes])
  LIBVIRT_ARG_WITH([STRATOVIRT_USER], [username to run STRATOVIRT system instance as],
                   ['platform dependent'])
  LIBVIRT_ARG_WITH([STRATOVIRT_GROUP], [groupname to run STRATOVIRT system instance as],
                   ['platform dependent'])
])

AC_DEFUN([LIBVIRT_DRIVER_CHECK_STRATOVIRT], [
  if test "$with_stratovirt" = "yes"; then
    AC_DEFINE_UNQUOTED([WITH_STRATOVIRT], 1, [whether STRATOVIRT driver is enabled])
  fi
  AM_CONDITIONAL([WITH_STRATOVIRT], [test "$with_stratovirt" = "yes"])

  if test $with_freebsd = yes || test $with_macos = yes; then
    default_stratovirt_user=root
    default_stratovirt_group=wheel
  else
    case $(grep ^ID= /etc/os-release 2>/dev/null) in
      *arch*)
        default_stratovirt_user=nobody
        default_stratovirt_group=nobody
        ;;
      *centos*|*fedora*|*gentoo*|*rhel*|*suse*)
        default_stratovirt_user=stratovirt
        default_stratovirt_group=stratovirt
        ;;
      *debian*)
        default_stratovirt_user=libvirt-stratovirt
        default_stratovirt_group=libvirt-stratovirt
        ;;
      *ubuntu*)
        default_stratovirt_user=libvirt-stratovirt
        default_stratovirt_group=kvm
        ;;
      *)
        default_stratovirt_user=root
        default_stratovirt_group=root
        ;;
    esac
    AC_MSG_CHECKING([for STRATOVIRT credentials ($default_stratovirt_user:$default_stratovirt_group)])
    if getent passwd "$default_stratovirt_user" >/dev/null 2>&1 && \
       getent group "$default_stratovirt_group" >/dev/null 2>&1; then
      AC_MSG_RESULT([ok])
    else
      AC_MSG_RESULT([not found, using root:root instead])
      default_stratovirt_user=root
      default_stratovirt_group=root
    fi
  fi

  if test "x$with_stratovirt_user" = "xplatform dependent" ; then
    STRATOVIRT_USER="$default_stratovirt_user"
  else
    STRATOVIRT_USER="$with_stratovirt_user"
  fi
  if test "x$with_stratovirt_group" = "xplatform dependent" ; then
    STRATOVIRT_GROUP="$default_stratovirt_group"
  else
    STRATOVIRT_GROUP="$with_stratovirt_group"
  fi
  AC_DEFINE_UNQUOTED([STRATOVIRT_USER], ["$STRATOVIRT_USER"], [STRATOVIRT user account])
  AC_DEFINE_UNQUOTED([STRATOVIRT_GROUP], ["$STRATOVIRT_GROUP"], [STRATOVIRT group account])
])

AC_DEFUN([LIBVIRT_DRIVER_RESULT_STRATOVIRT], [
  LIBVIRT_RESULT([STRATOVIRT], [$with_stratovirt])
])