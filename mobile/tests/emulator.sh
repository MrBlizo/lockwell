#!/usr/bin/env bash
# End-to-end check on an Android emulator (run by .github/workflows/android.yml):
# install the debug APK, create a vault, add a login, then fill it into a login
# screen through Lockwell's autofill service. Screens are read with uiautomator
# (Lockwell blocks screenshots).
set -u
APK="$1"
RELEASE="${2:-}"
PKG=app.lockwell.android
PW=CorrectHorseBattery77Staple
fail() {
  echo "FAILED: $*"
  echo "---- screen ----"
  dump | tr '>' '\n' | grep -E 'text="[^"]+"|content-desc="[^"]+"|EditText' | sed -E 's/.*(text="[^"]*").*(class="[^"]*").*(content-desc="[^"]*").*(bounds="[^"]*").*/\1 \2 \3 \4/' | head -80
  echo "---- log ----"
  adb logcat -d | grep -iE "lockwell|AndroidRuntime|tauri|RustStdout|Autofill" | tail -150
  exit 1
}
dump() {
  adb shell uiautomator dump /sdcard/ui.xml >/dev/null 2>&1
  adb shell cat /sdcard/ui.xml 2>/dev/null
}
# Centre of the node whose text or description is $1 (exactly, else containing it),
# or with class $1 when it starts with "class:".
find_node() {
  dump | python3 -c '
import re, sys
x = sys.stdin.read()
want = sys.argv[1]
nodes = []
for node in re.findall(r"<node [^>]*>", x):
    t = re.search(r"\btext=\"([^\"]*)\"", node).group(1)
    d = re.search(r"content-desc=\"([^\"]*)\"", node).group(1)
    c = re.search(r"class=\"([^\"]*)\"", node).group(1)
    b = list(map(int, re.findall(r"\d+", re.search(r"bounds=\"([^\"]*)\"", node).group(1))))
    if b[2] > b[0] and b[3] > b[1]:
        nodes.append((t, d, c, b))
def centre(b):
    return "%d %d" % ((b[0] + b[2]) // 2, (b[1] + b[3]) // 2)
if want.startswith("class:"):
    name, _, nth = want[6:].partition("#")
    hits = [b for t, d, c, b in nodes if c == name][int(nth or 1) - 1:]
else:
    hits = [b for t, d, c, b in nodes if want in (t, d)] or [b for t, d, c, b in nodes if want in t or want in d]
if hits:
    print(centre(hits[0]))
' "$1"
}
wait_for() {
  for i in $(seq 1 "${2:-30}"); do
    [ -n "$(find_node "$1")" ] && return 0
    # A slow emulator sometimes shows "<app> isn't responding" over everything.
    if [ -n "$(find_node "isn't responding")" ]; then
      w=$(find_node "Wait")
      [ -n "$w" ] && adb shell input tap $w
      sleep 2
      continue
    fi
    # Something else came to the front (the home screen recovering): bring Lockwell back.
    # (Not while Android's own settings are expected in front: NO_REFOCUS.)
    if [ -z "${NO_REFOCUS:-}" ] && [ $((i % 5)) -eq 0 ] && ! adb shell dumpsys window | grep -E "mCurrentFocus|mFocusedApp" | grep -q "$PKG"; then
      adb shell am start -n "$PKG/${FRONT:-.MainActivity}" >/dev/null
      sleep 2
    fi
    # Below the visible part of the page? Scroll down a little every few tries.
    if [ $((i % 3)) -eq 0 ]; then
      size=$(adb shell wm size | grep -o '[0-9]*x[0-9]*' | tail -1)
      w=${size%x*}; h=${size#*x}
      # Inside the page (a keyboard can take the bottom half of the screen).
      adb shell input swipe $((w / 2)) $((h * 45 / 100)) $((w / 2)) $((h * 15 / 100)) 400
    fi
    sleep 1
  done
  fail "\"$1\" never appeared"
}
tap() {
  wait_for "$1" "${2:-30}"
  # Reading the screen sometimes comes back empty on a busy emulator: read again.
  for _ in 1 2 3 4 5; do
    at=$(find_node "$1")
    if [ -n "$at" ]; then
      adb shell input tap $at
      sleep 1
      return 0
    fi
    sleep 1
  done
  fail "\"$1\" vanished before it could be tapped"
}
# The first-run setup after creating a vault: skip what's left of it.
finish_setup() {
  for _ in $(seq 1 10); do
    if [ -n "$(find_node "Start using Lockwell")" ]; then
      tap "Start using Lockwell"
      return 0
    fi
    for b in "Not now" "Skip"; do
      if [ -n "$(find_node "$b")" ]; then
        tap "$b"
        continue 2
      fi
    done
    sleep 2
  done
  fail "the first-run setup didn't finish"
}
type_text() {
  adb shell input text "$1"
  sleep 0.5
}

# No on-screen keyboard: typed keys go straight to the focused field, and
# nothing covers the next one.
for ime in $(adb shell ime list -s | tr -d '\r'); do adb shell ime disable "$ime" >/dev/null; done
adb install -r "$APK" || fail "install"
# Let the freshly booted emulator settle before starting.
sleep 20
adb logcat -c
adb shell am start -n $PKG/.MainActivity
sleep 5

echo "== create a vault"
tap "Create a new vault" 60
tap "class:android.widget.EditText#1"
type_text "$PW"
tap "class:android.widget.EditText#2"
type_text "$PW"
tap "I understand"
tap "Create vault"
echo "ok"

echo "== setup: one tap makes Lockwell the autofill service"
tap "Use Lockwell for autofill" 60
# Android answers with "Make sure you trust this app" (OK), or first with its
# list of autofill services (choose Lockwell). Android's window stays in front.
NO_REFOCUS=1
for _ in $(seq 1 20); do
  if [ -n "$(find_node "OK")" ]; then
    tap "OK"
    break
  fi
  if [ -n "$(find_node "Lockwell")" ] && [ -z "$(find_node "Use Lockwell for autofill")" ]; then
    tap "Lockwell"
    continue
  fi
  sleep 1
done
unset NO_REFOCUS
echo "---- after Android's prompt ----"
dump | tr '>' '\n' | grep -oE 'text="[^"]+"' | head -20
sleep 2
# Android may store the short or the full class name.
case "$(adb shell settings get secure autofill_service | tr -d '\r')" in
  "$PKG/.LockwellAutofillService" | "$PKG/$PKG.LockwellAutofillService") ;;
  *) fail "the one-tap setup didn't choose Lockwell" ;;
esac
echo "ok: Lockwell is the autofill service"
finish_setup
wait_for "Your vault is empty" 60
echo "ok"

echo "== add a login"
tap "New item"
tap "Login"
wait_for "Title"
tap "Title"
type_text "TestApp"
tap "Username"
type_text "sam@example.com"
tap "Password"
type_text "S3cretPass"
tap "Save"
wait_for "sam@example.com"
echo "ok"

echo "== autofill"
adb shell settings put secure autofill_service $PKG/.LockwellAutofillService
FRONT=.TestLoginActivity
adb shell am start -n $PKG/.TestLoginActivity
sleep 3
tap "username field"
tap "Fill with Lockwell" 20
wait_for "Pick one" 20
tap "TestApp"
sleep 2
[ -n "$(dump | grep -o 'text="sam@example.com"')" ] || fail "the username wasn't filled"
echo "ok: filled"

echo "== unlocked: the remembered login is offered right above the field"
adb shell am force-stop $PKG
adb shell am start -n $PKG/.MainActivity
sleep 4
wait_for "Unlock Lockwell" 30
tap "class:android.widget.EditText#1"
type_text "$PW"
tap "Unlock"
wait_for "TestApp" 60
adb shell am start -n $PKG/.TestLoginActivity
sleep 3
tap "username field"
tap "sam@example.com" 20
sleep 2
[ -n "$(dump | grep -o 'text="sam@example.com"')" ] || fail "the one-tap suggestion didn't fill"
echo "ok: one tap"

echo "== locked: unlock, and the one login for this app fills by itself"
adb shell am force-stop $PKG
adb shell am start -n $PKG/.TestLoginActivity
sleep 3
tap "username field"
tap "Fill with Lockwell" 20
wait_for "Unlock Lockwell" 20
tap "class:android.widget.EditText"
type_text "$PW"
tap "Unlock"
for _ in $(seq 1 30); do
  dump | grep -q 'text="sam@example.com"' && break
  sleep 1
done
[ -n "$(dump | grep -o 'text="sam@example.com"')" ] || fail "the login wasn't filled after unlocking"
echo "ok: filled after unlocking, no list"

if adb logcat -d | grep -q "FATAL EXCEPTION"; then fail "the app crashed"; fi

if [ -n "$RELEASE" ]; then
  echo "== release build (R8): start, create a vault, add a login"
  FRONT=.MainActivity
  adb uninstall $PKG >/dev/null
  adb install "$RELEASE" || fail "install the release build"
  adb logcat -c
  adb shell am start -n $PKG/.MainActivity
  sleep 5
  tap "Create a new vault" 60
  tap "class:android.widget.EditText#1"
  type_text "$PW"
  tap "class:android.widget.EditText#2"
  type_text "$PW"
  tap "I understand"
  tap "Create vault"
  finish_setup
  wait_for "Your vault is empty" 60
  tap "New item"
  tap "Login"
  tap "Title"
  type_text "Release"
  tap "Save"
  wait_for "Release" 30
  tap "Back"
  tap "Settings"
  wait_for "Fingerprint unlock"
  wait_for "Fill passwords in apps and browsers"
  if adb logcat -d | grep -q "FATAL EXCEPTION"; then fail "the release build crashed"; fi
  echo "ok: release build"
fi
echo "ALL PASSED"
