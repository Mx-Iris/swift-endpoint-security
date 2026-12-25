#!/bin/zsh -f
# Builds endpoint-security-checks, signs it, and runs it as root in a macOS virtual machine.
#
#   run-virtual-machine-checks.zsh <user@host> [options]
#
#   --virtual-machine <name>   Start this VirtualBuddy machine first and save it afterwards,
#                              unless it is running already.
#   --only <text>              Run only the checks whose name contains the text.
#   --scratch-path <path>      Where SwiftPM builds.
#   --tests                    Also run the unit tests. They are built here, with what they link sent
#                              along, so the virtual machine needs no Xcode.
#
# Nothing is ever run on this Mac; it only builds. The checks of what is new in macOS 27 run when the
# virtual machine has it.
#
# The virtual machine needs System Integrity Protection turned off, because the program is signed ad
# hoc although it carries a restricted entitlement; key-based ssh; sudo without a password; and Full
# Disk Access for remote login.
#
# Exit status: 0 when every check passed.

set -u
packageDirectory=${0:A:h:h}
host=${1:?usage: run-virtual-machine-checks.zsh <user@host> [options]}; shift
machine= only= runsTests=false
scratchPath=$packageDirectory/.build
while (( $# )); do
    case $1 in
        --virtual-machine) machine=$2; shift 2 ;;
        --only) only=$2; shift 2 ;;
        --scratch-path) scratchPath=$2; shift 2 ;;
        --tests) runsTests=true; shift ;;
        *) print -u2 "unknown option: $1"; exit 64 ;;
    esac
done

staging=$(mktemp -d ${TMPDIR:-/tmp}/endpoint-security-checks.XXXXXX)
connection=(-o BatchMode=yes -o ConnectTimeout=5 -o ServerAliveInterval=15)
startedMachine=false
cleanUp() {
    ssh $connection $host 'rm -rf endpoint-security-checks-run' 2> /dev/null
    if $startedMachine; then vbctl save $machine > /dev/null; fi
    rm -r $staging
}
trap cleanUp EXIT

# `queued-build` serializes builds on the machines that have it.
build=(swift build --package-path $packageDirectory --scratch-path $scratchPath --product endpoint-security-checks)
queue=()
(( $+commands[queued-build] )) && queue=(queued-build nice)
$queue $build > $staging/build.log 2>&1 || { tail -30 $staging/build.log; exit 1; }
program=$($build --show-bin-path)/endpoint-security-checks
if $runsTests; then
    buildTests=(swift build --package-path $packageDirectory --scratch-path $scratchPath --build-tests)
    $queue $buildTests > $staging/build.log 2>&1 || { tail -30 $staging/build.log; exit 1; }
    tests=$staging/tests
    developer=$(xcode-select -p) platform=$(xcode-select -p)/Platforms/MacOSX.platform/Developer
    # Some tests compare the library with the headers, and look for them where Xcode has them.
    headers=Platforms/MacOSX.platform/Developer/SDKs/MacOSX.sdk/usr/include
    mkdir -p $tests/Frameworks $tests/Developer/$headers
    cp -R $developer/$headers/EndpointSecurity $tests/Developer/$headers/
    cp -R $($buildTests --show-bin-path)/*Tests.xctest \
        $developer/Toolchains/XcodeDefault.xctoolchain/usr/libexec/swift/pm/swiftpm-testing-helper $tests/
    cp -R $platform/Library/Frameworks/*.framework $platform/Library/PrivateFrameworks/XC*.framework \
        $platform/usr/lib/{libXCTestSwiftSupport,lib_TestingInterop}.dylib $tests/Frameworks/
fi

# makeBundle <name> <entitled: true|false>. Only a bundle can carry a provisioning profile, should the
# program ever be signed with one.
makeBundle() {
    local bundle=$staging/$1.app
    mkdir -p $bundle/Contents/MacOS
    cp $program $bundle/Contents/MacOS/
    plutil -create xml1 $bundle/Contents/Info.plist
    plutil -insert CFBundleExecutable -string endpoint-security-checks $bundle/Contents/Info.plist
    plutil -insert CFBundleIdentifier -string endpoint-security-checks $bundle/Contents/Info.plist
    plutil -insert CFBundlePackageType -string APPL $bundle/Contents/Info.plist
    local entitlements=()
    if $2; then
        plutil -create xml1 $staging/entitlements.plist
        plutil -insert 'com\.apple\.developer\.endpoint-security\.client' -bool true $staging/entitlements.plist
        entitlements=(--entitlements $staging/entitlements.plist)
    fi
    codesign --force --sign - $entitlements $bundle 2> /dev/null
}
makeBundle Entitled true || exit 1
makeBundle Unentitled false || exit 1

if [[ -n $machine ]] && ! vbctl list --running | grep -qF $machine; then
    vbctl start $machine > /dev/null && startedMachine=true
fi
for attempt in {1..20}; do ssh $connection $host true 2> /dev/null && break; sleep 1; done
ssh $connection $host 'rm -rf endpoint-security-checks-run && mkdir endpoint-security-checks-run' || exit 1
scp -q $connection -r $staging/Entitled.app $staging/Unentitled.app ${host}:endpoint-security-checks-run/ || exit 1

checkCode=0 ranChecks=false
runChecks() { # <bundle> <requirement> [sudo]
    ssh $connection $host "${3:-} ./endpoint-security-checks-run/$1.app/Contents/MacOS/endpoint-security-checks $2 ${(qq)only}"
    case $? in
        0) ranChecks=true ;;
        # A filter can leave a kind of check without any member.
        3) [[ -n $only ]] || checkCode=1 ;;
        *) ranChecks=true; checkCode=1 ;;
    esac
}
systemVersion=$(ssh $connection $host 'sw_vers -productVersion')
[[ $systemVersion == <->.* ]] || { print -u2 "cannot read the system version of $host"; exit 1; }
runChecks Unentitled unentitled 'sudo -n'
runChecks Entitled ordinaryUser
runChecks Entitled root 'sudo -n'
if (( ${systemVersion%%.*} >= 27 )); then runChecks Entitled descendants; fi
$ranChecks || { print -u2 "no check matches"; checkCode=1; }

if $runsTests; then
    tar -C $tests -cf - . | ssh $connection $host 'mkdir endpoint-security-checks-run/tests && tar -xf - -C endpoint-security-checks-run/tests'
    ssh $connection $host '
        cd endpoint-security-checks-run/tests || exit 1
        export DYLD_FRAMEWORK_PATH=$PWD/Frameworks DYLD_LIBRARY_PATH=$PWD/Frameworks DEVELOPER_DIR=$PWD/Developer
        code=0
        for bundle in *Tests.xctest; do
            program=$PWD/$bundle/Contents/MacOS/${bundle%.xctest}
            ./swiftpm-testing-helper --test-bundle-path $program $program --testing-library swift-testing > tests.log 2>&1 || code=1
            grep -E "recorded an issue|Test run with|rror:" tests.log
        done
        exit $code' || checkCode=1
fi
exit $checkCode
