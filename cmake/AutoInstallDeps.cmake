# cmake/AutoInstallDeps.cmake
#
# Best-effort automatic installation of the OpenSSL / wolfSSL development
# packages (headers + import/static libraries) through the system package
# manager, used when CMake's own discovery (find_package / find_path /
# find_library) comes up empty-handed. This lets the repository stay free of
# vendored OpenSSL / wolfSSL source trees: any machine with one of the
# supported package managers can configure and build out of the box.
#
# Supported packages and their per-manager spellings:
#   apt-get  (Debian/Ubuntu)  -> libssl-dev / libwolfssl-dev / libuv1-dev
#   dnf|yum  (Fedora/RHEL)    -> openssl-devel / wolfssl-devel / libuv-devel
#   zypper   (openSUSE/SLES)  -> libopenssl-devel / wolfssl-devel / libuv-devel
#   apk      (Alpine)         -> openssl-dev / wolfssl-dev / libuv-dev
#   pacman   (Arch Linux)     -> openssl / wolfssl / libuv
#   pacman + MSYS2/MinGW      -> mingw-w64-<arch>-openssl / -wolfssl / -libuv
#   vcpkg    (Windows / MSVC) -> openssl, wolfssl, libuv (classic mode)#
# On non-root accounts the system package manager is invoked through `sudo`.
# If installation fails (no sudo rights, offline machine, unknown manager),
# a FATAL_ERROR is raised whose message lists the manual alternatives, so
# misconfiguration never fails silently.
#
# Exported to the caller (PARENT_SCOPE):
#   AUTO_INSTALL_PREFIX - non-empty only for vcpkg: the per-triplet install
#                         prefix that must be appended to CMAKE_PREFIX_PATH
#                         before re-running the find_* calls.

# auto_install_dependencies(<pkg> [<pkg> ...])
#   <pkg> is one of the generic names "openssl" / "wolfssl"; the function
#   translates them into each package manager's own spelling.
function(auto_install_dependencies)
    set(AUTO_INSTALL_PREFIX "" PARENT_SCOPE)

    # ---- Windows (non-MinGW): vcpkg in classic mode ------------------------
    # vcpkg is preinstalled on GitHub Actions runners (VCPKG_INSTALLATION_ROOT)
    # and commonly at VCPKG_ROOT or C:/vcpkg on developer machines. Installing
    # the requested packages and returning the per-triplet prefix is enough:
    # the caller appends it to CMAKE_PREFIX_PATH so the subsequent
    # find_package()/find_path()/find_library() calls pick the packages up.
    if(WIN32 AND NOT MINGW)
        set(_vcpkg_root "")
        set(_vcpkg_cands "$ENV{VCPKG_ROOT};$ENV{VCPKG_INSTALLATION_ROOT};C:/vcpkg")
        foreach(_cand IN LISTS _vcpkg_cands)
            if(EXISTS "${_cand}/vcpkg.exe")
                set(_vcpkg_root "${_cand}")
                break()
            endif()
        endforeach()
        if(_vcpkg_root STREQUAL "")
            message(FATAL_ERROR
                "vcpkg not found (looked at VCPKG_ROOT, VCPKG_INSTALLATION_ROOT "
                "and C:/vcpkg). Install OpenSSL/wolfSSL manually via "
                "'vcpkg install openssl wolfssl' and point CMAKE_PREFIX_PATH at "
                "the vcpkg installed/<triplet> directory, or bootstrap vcpkg "
                "from https://github.com/microsoft/vcpkg.")
        endif()

        # Allow a non-default triplet (e.g. x86-windows, x64-windows-static)
        # without editing this file: -DMYSOCKS_VCPKG_TRIPLET=<triplet>.
        set(_triplet "x64-windows")
        if(DEFINED MYSOCKS_VCPKG_TRIPLET)
            set(_triplet "${MYSOCKS_VCPKG_TRIPLET}")
        endif()

        message(STATUS "Auto-install via vcpkg: ${ARGN} (triplet ${_triplet})")
        execute_process(
            COMMAND "${_vcpkg_root}/vcpkg.exe" install ${ARGN} --triplet "${_triplet}"
            RESULT_VARIABLE _rc)
        if(NOT _rc EQUAL 0)
            message(FATAL_ERROR
                "vcpkg install failed (exit ${_rc}). Install the packages "
                "manually with '${_vcpkg_root}/vcpkg.exe install ${ARGN} "
                "--triplet ${_triplet}' and retry cmake.")
        endif()
        set(AUTO_INSTALL_PREFIX "${_vcpkg_root}/installed/${_triplet}" PARENT_SCOPE)
        return()
    endif()

    # ---- MSYS2 / MinGW: pacman with the mingw-w64 package prefix -----------
    # The MinGW64 toolchain links against /mingw64/{include,lib}, so the
    # mingw-w64-* flavours of the packages are required (the plain MSYS
    # "wolfssl" package targets the MSYS runtime and would not link).
    if(MINGW AND EXISTS "/usr/bin/pacman")
        set(_arch "x86_64")
        if(DEFINED ENV{MSYSTEM} AND "$ENV{MSYSTEM}" STREQUAL "MINGW32")
            set(_arch "i686")
        endif()
        set(_pkgs "")
        foreach(pkg IN LISTS ARGN)
            list(APPEND _pkgs "mingw-w64-${_arch}-${pkg}")
        endforeach()
        message(STATUS "Auto-install via MSYS2 pacman: ${_pkgs}")
        execute_process(
            COMMAND /usr/bin/pacman -S --noconfirm --needed ${_pkgs}
            RESULT_VARIABLE _rc)
        if(NOT _rc EQUAL 0)
            message(FATAL_ERROR
                "pacman install failed (exit ${_rc}). Install manually with "
                "'pacman -S ${_pkgs}' and retry cmake.")
        endif()
        # /mingw64 is on gcc's default search path; no extra prefix needed.
        return()
    endif()

    # ---- Unix: translate generic names into each manager's spelling --------
    set(_apt "")
    set(_dnf "")
    set(_zypper "")
    set(_apk "")
    set(_pacman "")
    foreach(pkg IN LISTS ARGN)
        if(pkg STREQUAL "openssl")
            list(APPEND _apt libssl-dev)
            list(APPEND _dnf openssl-devel)
            # openSUSE names the OpenSSL development package after its
            # library (libopenssl), not after the project.
            list(APPEND _zypper libopenssl-devel)
            list(APPEND _apk openssl-dev)
            list(APPEND _pacman openssl)
        elseif(pkg STREQUAL "wolfssl")
            list(APPEND _apt libwolfssl-dev)
            list(APPEND _dnf wolfssl-devel)
            list(APPEND _zypper wolfssl-devel)
            list(APPEND _apk wolfssl-dev)
            list(APPEND _pacman wolfssl)
        elseif(pkg STREQUAL "libuv")
            # Debian names the package after the library SONAME (libuv1);
            # every other distro names it after the project. The generic
            # "libuv" name also flows straight into the MSYS2 mingw-w64-*
            # prefix mapping and the vcpkg port name.
            list(APPEND _apt libuv1-dev)
            list(APPEND _dnf libuv-devel)
            list(APPEND _zypper libuv-devel)
            list(APPEND _apk libuv-dev)
            list(APPEND _pacman libuv)
        else()
            message(WARNING "auto_install_dependencies: unknown package '${pkg}', skipping")
        endif()
    endforeach()

    # System managers need root; go through sudo when we are a plain user.
    # If sudo is absent or needs a password, the install below fails and the
    # FATAL_ERROR afterwards explains the manual route.
    set(_sudo "")
    execute_process(COMMAND id -u
        OUTPUT_VARIABLE _uid OUTPUT_STRIP_TRAILING_WHITESPACE ERROR_QUIET)
    if(NOT _uid STREQUAL "0")
        find_program(SUDO_EXEC sudo)
        if(SUDO_EXEC)
            set(_sudo "${SUDO_EXEC}")
        endif()
    endif()

    if(_apt AND EXISTS "/usr/bin/apt-get")
        message(STATUS "Auto-install via apt-get: ${_apt}")
        execute_process(COMMAND ${_sudo} /usr/bin/apt-get install -y ${_apt}
            RESULT_VARIABLE _rc)
        set(_manager "apt-get install -y ${_apt}")
    elseif(_dnf AND EXISTS "/usr/bin/dnf")
        message(STATUS "Auto-install via dnf: ${_dnf}")
        execute_process(COMMAND ${_sudo} /usr/bin/dnf install -y ${_dnf}
            RESULT_VARIABLE _rc)
        set(_manager "dnf install -y ${_dnf}")
    elseif(_dnf AND EXISTS "/usr/bin/yum")
        # Older RHEL/CentOS images: yum understands the same package names.
        message(STATUS "Auto-install via yum: ${_dnf}")
        execute_process(COMMAND ${_sudo} /usr/bin/yum install -y ${_dnf}
            RESULT_VARIABLE _rc)
        set(_manager "yum install -y ${_dnf}")
    elseif(_zypper AND EXISTS "/usr/bin/zypper")
        # openSUSE / SLES. --non-interactive skips the confirmation prompt
        # (there is no "-y" equivalent in zypper).
        message(STATUS "Auto-install via zypper: ${_zypper}")
        execute_process(COMMAND ${_sudo} /usr/bin/zypper --non-interactive install ${_zypper}
            RESULT_VARIABLE _rc)
        set(_manager "zypper install ${_zypper}")
    elseif(_apk AND EXISTS "/sbin/apk")
        message(STATUS "Auto-install via apk: ${_apk}")
        execute_process(COMMAND ${_sudo} /sbin/apk add ${_apk}
            RESULT_VARIABLE _rc)
        set(_manager "apk add ${_apk}")
    elseif(_pacman AND EXISTS "/usr/bin/pacman")
        # Arch Linux native pacman (the MSYS2 case was handled above).
        message(STATUS "Auto-install via pacman: ${_pacman}")
        execute_process(COMMAND ${_sudo} /usr/bin/pacman -S --noconfirm --needed ${_pacman}
            RESULT_VARIABLE _rc)
        set(_manager "pacman -S ${_pacman}")
    else()
        message(FATAL_ERROR
            "No supported package manager found for auto-installing ${ARGN} "
            "(tried apt-get, dnf/yum, zypper, apk, pacman, vcpkg). Install the "
            "OpenSSL/wolfSSL development packages manually and re-run cmake.")
    endif()

    if(NOT _rc EQUAL 0)
        message(FATAL_ERROR
            "Automatic dependency installation failed (exit ${_rc}). Install "
            "the packages manually with '${_manager}' (add 'apt-get update' "
            "first on a fresh Debian/Ubuntu container if package lists are "
            "missing) and re-run cmake.")
    endif()
endfunction()
