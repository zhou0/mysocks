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
#   vcpkg    (Windows: MSVC, or MinGW without pacman in PATH) -> openssl,
#                               wolfssl, libuv (classic mode; x64-windows
#                               triplet for MSVC, x64-mingw-dynamic for MinGW)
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
#   <pkg> is one of the generic names "openssl" / "wolfssl" / "libuv"; the
#   function translates them into each package manager's own spelling.
function(auto_install_dependencies)
    set(AUTO_INSTALL_PREFIX "" PARENT_SCOPE)

    # Locate pacman through PATH. Do NOT test for the hardcoded
    # "/usr/bin/pacman": CMake is a native Windows program and does not
    # understand MSYS2 POSIX paths, so that EXISTS test is always false -
    # even when cmake runs inside an MSYS2 MINGW64 shell with pacman
    # installed (this is exactly what broke auto-installation on MinGW).
    # find_program() searches PATH, which contains C:\msys64\usr\bin in an
    # MSYS2 shell, and the result is also directly executable by
    # execute_process(), unlike the POSIX path.
    find_program(PACMAN_EXECUTABLE pacman)

    # ---- MSYS2 / MinGW: pacman with the mingw-w64 package prefix -----------
    # The MinGW64 toolchain links against /mingw64/{include,lib}, so the
    # mingw-w64-* flavours of the packages are required (the plain MSYS
    # "wolfssl" package targets the MSYS runtime and would not link).
    if(MINGW AND PACMAN_EXECUTABLE)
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
            COMMAND "${PACMAN_EXECUTABLE}" -S --noconfirm --needed ${_pkgs}
            RESULT_VARIABLE _rc)
        if(NOT _rc EQUAL 0)
            message(FATAL_ERROR
                "pacman install failed (exit ${_rc}). Install manually with "
                "'pacman -S ${_pkgs}' and retry cmake.")
        endif()
        # pacman installs mingw-w64-x86_64-* packages into <MSYS2 root>/mingw64
        # (or <root>/mingw32 for the i686 flavour). That tree is only on the
        # compiler's default search path when BOTH cmake and gcc come from the
        # same MSYS2 environment; a standalone Windows cmake never looks
        # there, so discovery would still fail right after a successful
        # install. Derive the MSYS2 root from pacman's own location
        # (<root>/usr/bin/pacman.exe - three directory levels up), and hand
        # the mingw prefix back to the caller, which appends it to
        # CMAKE_PREFIX_PATH before re-running the find_* calls.
        get_filename_component(_msys_root "${PACMAN_EXECUTABLE}" DIRECTORY) # <root>/usr/bin
        get_filename_component(_msys_root "${_msys_root}" DIRECTORY)        # <root>/usr
        get_filename_component(_msys_root "${_msys_root}" DIRECTORY)        # <root>
        if(_arch STREQUAL "x86_64")
            set(_mingw_prefix "mingw64")
        else()
            set(_mingw_prefix "mingw32")
        endif()
        # Work on a local variable: set(... PARENT_SCOPE) does NOT make the
        # value visible in the function's own scope, so diagnostics below
        # must not read AUTO_INSTALL_PREFIX.
        set(_prefix "${_msys_root}/${_mingw_prefix}")
        # Self-diagnostics: print where re-discovery will look, and warn
        # loudly if the expected header is not there (wrong MSYS2 root, or
        # pacman from a different installation than the mingw64 tree).
        message(STATUS "MSYS2 root: ${_msys_root}; "
            "re-discovery prefix: ${_prefix}")
        if(NOT EXISTS "${_prefix}/include/wolfssl/options.h")
            message(WARNING
                "wolfssl/options.h NOT found under ${_prefix} even though "
                "pacman reported success. Check that the MSYS2 installation "
                "owning '${PACMAN_EXECUTABLE}' really contains the "
                "mingw-w64-wolfssl package.")
        else()
            message(STATUS "Found ${_prefix}/include/wolfssl/options.h")
        endif()
        set(AUTO_INSTALL_PREFIX "${_prefix}" PARENT_SCOPE)
        return()
    endif()

    # ---- Windows without pacman in PATH (MSVC, or standalone MinGW): vcpkg -
    # vcpkg is preinstalled on GitHub Actions runners (VCPKG_INSTALLATION_ROOT)
    # and commonly at VCPKG_ROOT or C:/vcpkg on developer machines. Installing
    # the requested packages and returning the per-triplet prefix is enough:
    # the caller appends it to CMAKE_PREFIX_PATH so the subsequent
    # find_package()/find_path()/find_library() calls pick the packages up.
    if(WIN32)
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

        # MSVC uses the default x64-windows triplet. A MinGW toolchain without
        # pacman in PATH falls back to vcpkg's community MinGW triplet, which
        # builds the libraries against the MinGW runtime. Both can be
        # overridden without editing this file: -DMYSOCKS_VCPKG_TRIPLET=<t>.
        set(_triplet "x64-windows")
        if(MINGW)
            set(_triplet "x64-mingw-dynamic")
        endif()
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
    elseif(_pacman AND PACMAN_EXECUTABLE)
        # Arch Linux native pacman (the MSYS2 case was handled above, and
        # PACMAN_EXECUTABLE was located through PATH - see the comment there
        # for why a hardcoded /usr/bin path must not be used).
        message(STATUS "Auto-install via pacman: ${_pacman}")
        execute_process(COMMAND "${PACMAN_EXECUTABLE}" -S --noconfirm --needed ${_pacman}
            RESULT_VARIABLE _rc)
        set(_manager "pacman -S ${_pacman}")
    else()
        message(FATAL_ERROR
            "No supported package manager found for auto-installing ${ARGN}. "
            "Supported: apt-get, dnf/yum, zypper, apk, pacman (Arch Linux), "
            "MSYS2 pacman (MinGW) and vcpkg (Windows). On MinGW, run cmake "
            "from an MSYS2 MINGW64 shell so pacman is on PATH, or point CMake "
            "at the libraries directly, e.g.: cmake -B build "
            "-DWOLFSSL_INCLUDE_DIR=<dir> -DWOLFSSL_LIBRARY=<file> "
            "-DLIBUV_INCLUDE_DIR=<dir> -DLIBUV_LIBRARY=<file>")
    endif()

    if(NOT _rc EQUAL 0)
        message(FATAL_ERROR
            "Automatic dependency installation failed (exit ${_rc}). Install "
            "the packages manually with '${_manager}' (add 'apt-get update' "
            "first on a fresh Debian/Ubuntu container if package lists are "
            "missing) and re-run cmake.")
    endif()
endfunction()
