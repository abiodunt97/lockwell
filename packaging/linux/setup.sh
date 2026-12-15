#!/bin/sh
# Lockwell setup for Linux. scripts/build-installer.sh puts this script in front of a .tar.gz
# of the install folder and fills in @VERSION@ and @ARCH@. The result is
# lockwell-<version>-linux-<arch>.run:
#
#   sudo sh lockwell-<version>-linux-<arch>.run               install, or update
#   sudo sh lockwell-<version>-linux-<arch>.run --uninstall   uninstall
#   sudo /opt/lockwell/uninstall                               uninstall
#
# Installing:
#   1. offers FUSE 3 and WebKitGTK 4.1 when they're missing, with the system's package manager
#   2. stops Lockwell when it runs from /opt/lockwell, if the user agrees: replacing its files
#      would cut off unlocked items
#   3. puts the install folder in /opt/lockwell (the layout in packaging/linux/README.md) and
#      links lockwell and lockwell-desktop into /usr/local/bin
#   4. runs "lockwell register-shell" as the user who ran sudo. Lockwell refuses to run as root.
#
# Uninstalling first says that locked items stay locked and what opens them. Then it stops
# Lockwell the same way, runs "lockwell unregister-shell" as that user and removes
# /opt/lockwell and the 2 links. Locked items, and Lockwell's list of them in
# ~/.local/state/lockwell, are never touched.
#
# Needs a terminal for its questions. Without one, every answer is no.

set -eu

VERSION='@VERSION@'
ARCH='@ARCH@'
PREFIX=/opt/lockwell
BINDIR=/usr/local/bin
# How long Lockwell gets to lock every item and stop, and how often it's asked meanwhile. It
# refuses while a lock, restore or password change is still being undone.
STOP_WAIT_SECS=30
STOP_AGAIN_SECS=10

say() { printf '%s\n' "$*"; }
die() {
  printf 'Lockwell setup: %s\n' "$*" >&2
  exit 1
}

# Draw the lock in terminal cells, so it needs no special font or image viewer.
# Keep every instruction and prompt outside the banner in the terminal's own colours.
banner() (
  if [ -t 1 ] && [ -z "${NO_COLOR+x}" ]; then
    case ${TERM:-}:${COLORTERM:-} in
      dumb:*|:*) ;;
      *256color*|*-direct:*|*:truecolor|*:24bit)
        size=$(stty size 2>/dev/null </dev/tty || true)
        cols=${size##* }
        label="$1  $VERSION  $ARCH"
        if [ "${cols:-0}" -ge 44 ] && [ "${#label}" -le 29 ] && command -v awk >/dev/null 2>&1; then
          awk -v label="$label" '
            BEGIN {
              lock[1] = "  ####  "
              lock[2] = " #    # "
              lock[3] = "########"
              lock[4] = "###  ###"
              lock[5] = "########"
              line[2] = "L O C K W E L L"
              line[4] = label
              # The raised edge, reflected lights and bottom bevel are greys 232-255.
              split("253 251 248 250 245", face)
              for (y = 1; y <= 5; y++) {
                prev = 0
                printf "\033[0;38;5;232m"
                for (x = 1; x <= 43; x++) {
                  t = x + y
                  c = face[y] + ((t >= 6 && t < 13) || (t >= 31 && t < 36) ? 2 : 0)
                  if (x >= 3 && x <= 10 && substr(lock[y], x-2, 1) == "#") c = 234
                  if (c != prev) printf "\033[48;5;%dm", c
                  prev = c
                  if (x == 14 && y == 2) printf "\033[1m"
                  printf "%s", (x >= 14 && x < 14 + length(line[y]) ? substr(line[y], x-13, 1) : " ")
                }
                printf "\033[0m\n"
              }
            }'
          exit 0
        fi
        ;;
    esac
  fi
  say "Lockwell $VERSION ($ARCH) - $1"
)

# ask QUESTION: 0 for yes. Enter means yes. Without a terminal, no.
ask() {
  printf '%s [Y/n] ' "$1"
  if ! read -r answer </dev/tty 2>/dev/null; then
    say ''
    return 1
  fi
  case $answer in
    '' | y | Y | yes | Yes | YES) return 0 ;;
    *) return 1 ;;
  esac
}

# The IDs of the processes that run the program at path $1, every user's.
pids_of() {
  for dir in /proc/[0-9]*; do
    if [ "$(readlink "$dir/exe" 2>/dev/null)" = "$1" ]; then
      printf '%s ' "${dir#/proc/}"
    fi
  done
}

running() {
  [ -n "$(pids_of "$PREFIX/lockwell")$(pids_of "$PREFIX/runtime/bin/java")" ]
}

# Runs a command as the user who ran sudo, with their home folder and runtime folder.
as_user() {
  sudo -u "$USER_NAME" -H env "XDG_RUNTIME_DIR=/run/user/$USER_ID" "$@"
}

# Asks Lockwell to lock every item and stop. With --unattended it keeps what the locks have to
# say (changes that didn't reach storage, for example), and the app shows it the next time it
# opens. A Lockwell from before that option answers with exit code 2, and gets the older command.
ask_to_stop() {
  status=0
  as_user "$PREFIX/lockwell" shutdown --unattended || status=$?
  if [ "$status" = 2 ]; then as_user "$PREFIX/lockwell" shutdown || true; fi
}

stop_lockwell() {
  running || return 0
  say 'Lockwell is running, and some items may be unlocked.'
  say "A lock, restore or password change that's still running is stopped and undone."
  ask 'Lock every item and stop Lockwell? Save your work in files from Lockwell first.' ||
    die 'Lockwell is still running. Nothing was changed.'
  while :; do
    # The app starts the controller again while it's open.
    desktop=$(pids_of "$PREFIX/lockwell-desktop")
    if [ -n "$desktop" ]; then
      # shellcheck disable=SC2086 # a list of process IDs
      kill $desktop 2>/dev/null || true
    fi
    waited=0
    while running && [ "$waited" -lt "$STOP_WAIT_SECS" ]; do
      if [ $((waited % STOP_AGAIN_SECS)) = 0 ]; then ask_to_stop; fi
      sleep 1
      waited=$((waited + 1))
    done
    running || return 0
    say "Lockwell couldn't stop yet. A file from Lockwell may still be open, or another account uses Lockwell."
    say 'If a lock, restore or password change was running, Lockwell is still undoing it, which can take a few minutes.'
    ask 'Try again?' || die 'Lockwell is still running. Nothing was changed.'
  done
}

# The system packages Lockwell needs, offered through the package manager that's installed.
offer_packages() {
  need_fuse=0
  need_webkit=0
  command -v fusermount3 >/dev/null 2>&1 || need_fuse=1
  if ! ldconfig -p 2>/dev/null | grep -q 'libwebkit2gtk-4\.1\.so\.0'; then need_webkit=1; fi
  [ $need_fuse = 1 ] || [ $need_webkit = 1 ] || return 0

  if command -v apt-get >/dev/null 2>&1; then
    tool=apt-get fuse=fuse3 webkit=libwebkit2gtk-4.1-0 install='apt-get install -y'
  elif command -v dnf >/dev/null 2>&1; then
    tool=dnf fuse=fuse3 webkit=webkit2gtk4.1 install='dnf install -y'
  elif command -v zypper >/dev/null 2>&1; then
    tool=zypper fuse=fuse3 webkit=libwebkit2gtk-4_1-0 install='zypper --non-interactive install'
  elif command -v pacman >/dev/null 2>&1; then
    tool=pacman fuse=fuse3 webkit=webkit2gtk-4.1 install='pacman -S --needed --noconfirm'
  else
    tool='' fuse=fuse3 webkit='WebKitGTK 4.1'
  fi
  packages=''
  [ $need_fuse = 0 ] || packages=$fuse
  [ $need_webkit = 0 ] || packages="$packages $webkit"
  packages=${packages# }

  say "Lockwell needs these packages: $packages"
  say 'FUSE 3 shows your unlocked files as a folder. WebKitGTK draws the Lockwell app.'
  if [ -n "$tool" ] && ask "Install them now with $tool?"; then
    # shellcheck disable=SC2086 # the command and the package names are separate words
    $install $packages || die "$tool couldn't install $packages. Nothing else was changed."
  else
    say 'Lockwell is installed without them. Without FUSE 3 you can lock items but not unlock'
    say 'them, and without WebKitGTK the app doesn'\''t open. Install them later with your package manager.'
  fi
}

# Links $BINDIR/NAME to $PREFIX/NAME, unless something else has that name.
link() {
  target="$BINDIR/$1"
  if [ -e "$target" ] && [ ! -L "$target" ]; then
    say "$target exists and isn't Lockwell's, so it's left as it is."
    return 0
  fi
  mkdir -p "$BINDIR"
  ln -sfn "$PREFIX/$1" "$target"
}

# Removes $BINDIR/NAME when it links to Lockwell.
unlink_ours() {
  target="$BINDIR/$1"
  if [ -L "$target" ] && [ "$(readlink "$target")" = "$PREFIX/$1" ]; then
    rm -f "$target"
  fi
}

install_lockwell() {
  self=$1
  marker=$(awk '/^__LOCKWELL_PAYLOAD__$/ { print NR + 1; exit }' "$self")
  [ -n "$marker" ] || die "$self has no files in it. Download it again."

  offer_packages
  stop_lockwell

  mkdir -p /opt
  work=$(mktemp -d /opt/.lockwell-setup.XXXXXX)
  trap 'rm -rf "$work"' EXIT
  tail -n +"$marker" "$self" | tar -xzf - -C "$work" || die "$self is damaged. Download it again."
  [ -x "$work/lockwell/lockwell" ] || die "$self is damaged. Download it again."

  # This script without the marker line and the files after it, to uninstall with later.
  head -n "$((marker - 2))" "$self" >"$work/lockwell/setup.sh"
  cat >"$work/lockwell/uninstall" <<EOF
#!/bin/sh
# Uninstalls Lockwell. Run it with sudo.
exec sh "$PREFIX/setup.sh" --uninstall "\$@"
EOF
  chown -R root:root "$work/lockwell"
  chmod 755 "$work/lockwell" "$work/lockwell/uninstall"
  chmod 644 "$work/lockwell/setup.sh"

  # Swap the folders, so a failure leaves the old install in place.
  rm -rf "$PREFIX.old"
  if [ -d "$PREFIX" ]; then mv "$PREFIX" "$PREFIX.old"; fi
  mv "$work/lockwell" "$PREFIX"
  rm -rf "$PREFIX.old"

  link lockwell
  link lockwell-desktop

  if ! as_user "$PREFIX/lockwell" register-shell; then
    say "Couldn't add Lockwell to your desktop. Run this as yourself to try again: lockwell register-shell"
  fi
  say ''
  say "Lockwell $VERSION is installed in $PREFIX."
  say 'Open it from your apps, or run lockwell-desktop. Other accounts on this computer run'
  say '"lockwell register-shell" once to add Lockwell to their own desktop.'
  say "To uninstall: sudo $PREFIX/uninstall"
}

uninstall_lockwell() {
  [ -x "$PREFIX/lockwell" ] || die "Lockwell isn't installed in $PREFIX."
  say 'Your locked items stay locked. To open them later, you need Lockwell or Cryptomator, and their passwords.'
  say 'If a lock, restore or password change was interrupted, finish it first: open Lockwell and go to Recovery.'
  # Asked only in a terminal, so a script can still uninstall.
  if (: </dev/tty) 2>/dev/null; then
    ask 'Uninstall Lockwell now?' || die 'Nothing was changed.'
  fi
  stop_lockwell
  as_user "$PREFIX/lockwell" unregister-shell || say "Couldn't take Lockwell off your desktop. Carrying on."
  unlink_ours lockwell
  unlink_ours lockwell-desktop
  rm -rf "$PREFIX"
  say 'Lockwell is uninstalled.'
  say 'Its list of items, its settings and its logs stay in ~/.local/state/lockwell.'
}

[ "$(uname -s)" = Linux ] || die 'this installs Lockwell on Linux.'
[ "$(id -u)" = 0 ] || die "run it with sudo: sudo sh $0"
USER_NAME=${SUDO_USER:-}
if [ -z "$USER_NAME" ] || [ "$USER_NAME" = root ]; then
  die 'run it with sudo from your own account, so it can set Lockwell up for you.'
fi
USER_ID=$(id -u "$USER_NAME")

case ${1:-} in
  '')
    [ "$(uname -m)" = "$ARCH" ] || die "this is for $ARCH computers, and this one is $(uname -m)."
    banner Setup
    install_lockwell "$0"
    ;;
  --uninstall)
    banner Uninstall
    uninstall_lockwell
    ;;
  *) die "unknown option: $1. Use --uninstall, or nothing to install." ;;
esac
exit 0
