#!/usr/bin/env python3
"""Write a login into Firefox's saved-password store without the plaintext leaving the process tree.

Firefox encrypts the stored login itself: a headless Firefox on a temporary copy of the
profile is driven over its Marionette socket (localhost) and calls Services.logins from
chrome context. The updated logins.json is then swapped into the real profile after a
backup. Firefox must be closed for the write, so it is SIGTERMed and relaunched.
"""
import configparser
import json
import os
import shutil
import socket
import subprocess
import tempfile
import time

MOZILLA_DIR = os.path.expanduser('~/.mozilla/firefox')
GITHUB_HOST = 'https://github.com'
FIREFOX_BINARIES = ('firefox-esr', 'firefox')
MARIONETTE_PORT = 2828
PROFILE_FILES = ('key4.db', 'cert9.db', 'pkcs11.txt', 'logins.json')

LIST_JS = """
const host = arguments[0], done = arguments[arguments.length - 1];
Services.logins.searchLoginsAsync({origin: host, formActionOrigin: host}).then(function (list) {
    done(list.map(l => l.username));
}, function (e) { done("error: " + e); });
"""

UPDATE_JS = """
const host = arguments[0], pass = arguments[1], aliases = arguments[2], done = arguments[3];
const wanted = aliases.map(a => a.toLowerCase());
Services.logins.searchLoginsAsync({origin: host, formActionOrigin: host}).then(function (list) {
    const targets = list.filter(l => wanted.includes(l.username.toLowerCase()));
    return Promise.all(targets.map(function (old) {
        const info = Components.classes["@mozilla.org/login-manager/loginInfo;1"]
            .createInstance(Components.interfaces.nsILoginInfo);
        info.init(host, host, null, old.username, pass, old.usernameField, old.passwordField);
        Services.logins.removeLogin(old);
        return Services.logins.addLoginAsync(info).catch(function (e) {
            return Services.logins.addLoginAsync(old).then(() => { throw e; });
        }).then(() => old.username);
    })).then(function (updated) { done(updated); });
}).catch(function (e) { done("error: " + e); });
"""


class _Marionette:
    def __init__(self, port=MARIONETTE_PORT, timeout=30):
        deadline = time.time() + timeout
        while True:
            try:
                self.sock = socket.create_connection(('127.0.0.1', port), timeout=120)
                break
            except OSError:
                if time.time() > deadline:
                    raise RuntimeError('Marionette port did not open')
                time.sleep(0.5)
        self.msg_id = 0
        self._recv()  # server handshake

    def _recv(self):
        header = b''
        while not header.endswith(b':'):
            chunk = self.sock.recv(1)
            if not chunk:
                raise RuntimeError('Marionette connection closed')
            header += chunk
        n = int(header[:-1])
        body = b''
        while len(body) < n:
            body += self.sock.recv(n - len(body))
        return json.loads(body)

    def call(self, name, params):
        self.msg_id += 1
        payload = json.dumps([0, self.msg_id, name, params]).encode()
        self.sock.sendall(f'{len(payload)}:'.encode() + payload)
        _, _, error, result = self._recv()
        if error is not None:
            raise RuntimeError(f'{name} failed: {error.get("error")}: {error.get("message")}')
        return result

    def close(self):
        self.sock.close()


def install_profile_dir():
    cp = configparser.ConfigParser()
    cp.read(os.path.join(MOZILLA_DIR, 'profiles.ini'))
    for section in cp.sections():
        if section.startswith('Install') and cp.has_option(section, 'Default'):
            return os.path.join(MOZILLA_DIR, cp.get(section, 'Default'))
    raise RuntimeError('no default Firefox install profile found in profiles.ini')


def _running_binaries():
    running = []
    for name in FIREFOX_BINARIES:
        if subprocess.run(['pgrep', '-x', name], capture_output=True).returncode == 0:
            running.append(name)
    return running


def close_firefox(timeout=30):
    names = _running_binaries()
    if not names:
        return names
    for name in names:
        subprocess.run(['pkill', '-TERM', '-x', name], capture_output=True)
    deadline = time.time() + timeout
    while _running_binaries():
        if time.time() > deadline:
            raise RuntimeError('Firefox did not exit after SIGTERM; refusing to force-kill it')
        time.sleep(0.5)
    return names


def launch_firefox(names, extra_args=()):
    procs = []
    for name in names:
        procs.append(subprocess.Popen([name, *extra_args], stdin=subprocess.DEVNULL,
                                      stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                      start_new_session=True))
    return procs


def _run_in_temp_profile(profile, script, args):
    temp = tempfile.mkdtemp(prefix='ff-login-')
    proc = None
    try:
        for name in PROFILE_FILES:
            src = os.path.join(profile, name)
            if os.path.exists(src):
                shutil.copy2(src, os.path.join(temp, name))
        proc = subprocess.Popen(
            ['firefox-esr', '--headless', '--no-remote', '--marionette', '--profile', temp],
            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            start_new_session=True)
        mn = _Marionette()
        try:
            mn.call('WebDriver:NewSession', {'capabilities': {'alwaysMatch': {}}})
            mn.call('Marionette:SetContext', {'value': 'chrome'})
            result = mn.call('WebDriver:ExecuteAsyncScript', {'script': script, 'args': args})
            time.sleep(3)
            try:
                mn.call('Marionette:Quit', {'flags': ['eAttemptQuit']})
            except RuntimeError:
                pass
        finally:
            mn.close()
        proc.wait(timeout=60)
        if isinstance(result, dict):
            result = result.get('value')
        if isinstance(result, str) and result.startswith('error:'):
            raise RuntimeError(f'Firefox Login Manager error: {result}')
        return result, os.path.join(temp, 'logins.json')
    except Exception:
        if proc and proc.poll() is None:
            proc.kill()
        shutil.rmtree(temp, ignore_errors=True)
        raise


def list_github_usernames():
    profile = install_profile_dir()
    running = _running_binaries()
    try:
        close_firefox()
        result, new_logins = _run_in_temp_profile(profile, LIST_JS, [GITHUB_HOST])
        shutil.rmtree(os.path.dirname(new_logins), ignore_errors=True)
    finally:
        if running:
            launch_firefox(running)
    return result


def save_github_logins(password, aliases):
    profile = install_profile_dir()
    running = _running_binaries()
    try:
        close_firefox()
        updated, new_logins = _run_in_temp_profile(profile, UPDATE_JS, [GITHUB_HOST, password, aliases])
        try:
            if not updated:
                raise RuntimeError('no saved Firefox GitHub login matches the given aliases; nothing written')
            live = os.path.join(profile, 'logins.json')
            backup = f'{live}.pre-agent-{time.strftime("%Y%m%d-%H%M%S")}'
            shutil.copy2(live, backup)
            staged = live + '.tmp-agent'
            shutil.copy2(new_logins, staged)
            os.replace(staged, live)
        finally:
            shutil.rmtree(os.path.dirname(new_logins), ignore_errors=True)
    finally:
        if running:
            launch_firefox(running)
    return updated
