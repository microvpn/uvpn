project('uvpn', 'c',
  version         : '0.1.0',
  license         : 'MPL-2.0',
  default_options : [
    'c_std=c11',
    'warning_level=2',
    'b_ndebug=if-release',
  ])

# libdco is a separate project.  For development against an uninstalled
# libdco build, point pkg-config at its build directory:
#   PKG_CONFIG_PATH=../libdco/build/meson-uninstalled meson setup build
libdco = dependency('libdco')

# Crypto/TLS backend: OpenSSL, or wolfSSL via its OpenSSL compat layer
# (-Dcrypto=wolfssl, with the wolfSSL install's lib/pkgconfig on
# PKG_CONFIG_PATH).
crypto_c_args = []
if get_option('crypto') == 'wolfssl'
    wolfssl = dependency('wolfssl')
    # wolfSSL installs its OpenSSL-compat headers under
    # <includedir>/wolfssl/openssl/.  Adding <includedir>/wolfssl to the
    # search path makes uvpn's #include <openssl/...> resolve to them.
    wolfssl_incdir = wolfssl.get_variable(pkgconfig : 'includedir') / 'wolfssl'
    crypto_deps = [wolfssl]
    # wolfSSL's compat headers need its generated build config (options.h)
    # included first; force-include it.  The extra -I makes
    # #include <openssl/...> resolve to <includedir>/wolfssl/openssl/...
    crypto_c_args += [
        '-include', 'wolfssl/options.h',
        '-I' + wolfssl_incdir,
        '-DUVPN_WOLFSSL',
    ]
else
    # 3.5: hybrid ML-KEM groups for the post-quantum key exchange
    libssl    = dependency('libssl',    version : '>=3.5', required : true)
    libcrypto = dependency('libcrypto', version : '>=3.5', required : true)
    crypto_deps = [libssl, libcrypto]
endif

uvpn_sources = [
    'src/main.c',
    'src/platform.c',
    'src/config.c',
    'src/reliable.c',
    'src/tls_wrap.c',
    'src/crypto.c',
    'src/rawkey.c',
    'src/resolve.c',
    'src/session.c',
    'src/log.c',
    'src/netconf.c',
    'src/netset.c',
    'src/plugin.c',
]

# The network settings as one set, for an embedder that applies uvpn's
# net-set itself (uvpn-windows' helper): built with the embedder's code,
# which links the socket library (ws2_32 on Windows)
netset_dep = declare_dependency(sources : files('src/netset.c'),
                                include_directories : include_directories('src'))

# A provider's host (docs/PROVIDER.md): portable C, no platform calls, for
# every client that runs a provider
phost_dep = declare_dependency(
    link_with           : static_library('phost', 'phost/phost.c'),
    include_directories : include_directories('phost'))
meson.override_dependency('uvpn-phost', phost_dep)

uvpn_c_args = ['-DUVPN_VERSION="@0@"'.format(meson.project_version())] + crypto_c_args
if get_option('trace')
    uvpn_c_args += '-DUVPN_TRACE'
endif
# Darwin hides what a file's _POSIX_C_SOURCE leaves out (mkdtemp(), ...),
# where glibc keeps it: keep its whole API in view, as on Linux
if host_machine.system() == 'darwin'
    uvpn_c_args += '-D_DARWIN_C_SOURCE'
endif

# Windows: libdco drives ovpn-dco-win; src/compat.h covers the POSIX calls,
# src/platform_win.c configures the adapter (IP Helper API) and src/win.c
# has the event loop's helpers.
platform_deps = []
if host_machine.system() == 'windows'
    uvpn_sources += ['src/platform_win.c', 'src/win.c', 'src/helper_win.c']
    cc = meson.get_compiler('c')
    # the POSIX names (strdup, …) are fine; MSVC deprecates them
    uvpn_c_args += ['-D_WIN32_WINNT=0x0A00', '-DWIN32_LEAN_AND_MEAN',
                    '-D_CRT_SECURE_NO_WARNINGS', '-D_CRT_NONSTDC_NO_WARNINGS']
    # mingw-w64: C99 printf (%zu) instead of msvcrt's
    if cc.get_id() != 'msvc'
        uvpn_c_args += '-D__USE_MINGW_ANSI_STDIO=1'
    endif
    platform_deps += [cc.find_library('ws2_32'), cc.find_library('iphlpapi')]
endif
# dlopen(), for plugins; in libc on recent glibc and elsewhere
platform_deps += dependency('dl', required : false)

# Stamp the running binary with the current git commit id.  vcs_tag()
# re-runs the command on every build and only rewrites version.h when the
# id changes, so the binary always identifies the commit it was built from.
version_h = vcs_tag(
    command  : ['git', 'describe', '--always', '--dirty', '--abbrev=12'],
    fallback : 'unknown',
    input    : 'src/version.h.in',
    output   : 'version.h',
)

# the build root for version.h; include/ for uvpn.h, the embedders' header
uvpn_inc = include_directories('.', 'include')

# The engine, for an application that links it and runs it itself
# (include/uvpn.h); the daemon is a main() around it
libuvpn = static_library('uvpn',
    sources              : uvpn_sources + [version_h],
    c_args               : uvpn_c_args,
    include_directories  : uvpn_inc,
    dependencies         : [libdco, dependency('threads')] + crypto_deps +
                           platform_deps)
uvpn_dep = declare_dependency(
    link_with            : libuvpn,
    include_directories  : include_directories('include'),
    dependencies         : [libdco, dependency('threads')] + crypto_deps +
                           platform_deps)

executable('uvpn',
    sources              : 'src/daemon.c',
    dependencies         : uvpn_dep,
    install              : true)

# test/run-embed-test.sh: a host running the engine over libdco's packet
# interface instead of a tun, as a NetworkExtension provider does.  POSIX
# only; no compiler check, which meson refuses when libdco is a subproject
# of the same build (uvpn-windows)
if host_machine.system() != 'windows'
    executable('embed-host',
        sources              : 'test/embed-host.c',
        dependencies         : uvpn_dep)
endif

# Plugins, which the plugin unit test loads.  A plugin takes libdco's types
# from its headers and links neither libdco nor uvpn
unit_args = {}
if host_machine.system() != 'windows'
    plugin_dep = libdco.partial_dependency(compile_args : true,
                                           includes : true)
    stub_plugin = shared_module('stub-plugin', 'test/unit/stub-plugin.c',
        name_prefix          : '',
        include_directories  : include_directories('include'),
        dependencies         : plugin_dep,
        build_by_default     : false)
    # the sample, for test/run-wire-filter-test.sh
    xor_plugin = shared_module('xor', 'plugins/xor/xor.c',
        name_prefix          : '',
        include_directories  : include_directories('include'),
        dependencies         : plugin_dep)
    unit_args = {'plugin' : [stub_plugin, xor_plugin]}
endif

# Unit tests (meson test).  A test may include the source file it covers, to
# reach its static helpers; it then links every other source.
unit_tests = {
    'config'   : ['src/config.c', 'src/log.c'],
    'main'     : uvpn_sources,
    'netconf'  : uvpn_sources,
    'netset'   : ['src/netset.c', 'src/log.c'],
    'plugin'   : ['src/plugin.c', 'src/log.c'],
    'rawkey'   : ['src/rawkey.c', 'src/log.c'],
    'reliable' : ['src/reliable.c', 'src/log.c'],
    'session'  : uvpn_sources,
    'tls_wrap' : ['src/tls_wrap.c', 'src/log.c'],
}
if host_machine.system() == 'windows'
    unit_tests = {} # they need POSIX
endif
foreach name, srcs : unit_tests
    covered = name == 'config' ? [] : ['src/@0@.c'.format(name)]
    linked = []
    foreach s : srcs
        if s not in covered and s != 'src/main.c'
            linked += s
        endif
    endforeach
    test(name,
        executable('test-' + name,
            sources             : ['test/unit/test-@0@.c'.format(name)] +
                                  linked + [version_h],
            c_args              : uvpn_c_args,
            include_directories : uvpn_inc,
            dependencies        : [libdco, dependency('threads')] +
                                  crypto_deps + platform_deps,
            build_by_default    : false),
        args : unit_args.get(name, []),
        suite : 'unit')
endforeach

# phost needs nothing of the platform, so its tests build anywhere, mingw
# included.  The fuzz target runs on generated inputs as a test; with
# clang, -fsanitize=fuzzer,address builds the same file for libFuzzer
test('phost',
    executable('test-phost', 'test/phost_test.c',
        dependencies     : phost_dep,
        build_by_default : false),
    suite : 'unit')
test('phost-fuzz',
    executable('test-phost-fuzz',
        'test/fuzz/phost_fuzz.c', 'test/fuzz/phost_fuzz_main.c',
        dependencies     : phost_dep,
        build_by_default : false),
    suite : 'unit')

# Static analysis: `meson compile -C build cppcheck`. It checks what this
# build compiles, with its flags, from the compile database.
cppcheck = find_program('cppcheck', required : false)
# It reads the top-level build's compile database, so not as a subproject.
if cppcheck.found() and not meson.is_subproject()
    # The compile database carries no macro the compiler predefines; without
    # the host's, cppcheck would check the other platforms' halves instead.
    if host_machine.system() == 'windows'
        cppcheck_args = ['-D_WIN32']
        if meson.get_compiler('c').get_id() != 'msvc'
            cppcheck_args += ['-D__MINGW32__']
        endif
    elif host_machine.system() == 'darwin'
        cppcheck_args = ['-D__APPLE__']
    else
        cppcheck_args = ['-D__linux__']
    endif
    run_target('cppcheck',
        command : [cppcheck,
                   '--project=' + meson.project_build_root() / 'compile_commands.json',
                   '--enable=warning,style,performance,portability',
                   '--inline-suppr',
                   '--suppress=missingIncludeSystem',
                   # a notice that the analysis was bounded, which fails
                   # the run on cppcheck 2.17
                   '--suppress=normalCheckLevelMaxBranches',
                   '--error-exitcode=1',
                   '--quiet'] + cppcheck_args)
elif not cppcheck.found()
    message('cppcheck not found: no cppcheck target')
endif
