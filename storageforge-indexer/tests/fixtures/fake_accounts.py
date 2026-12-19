#!/usr/bin/env python3
"""A host's account tools, faked for test_hostusers: id, getent, useradd, usermod, userdel, groupadd, gpasswd, chpasswd, passwd,
smbpasswd, pdbedit, sudo (-l -U only) and pkill, by the name this file is called under. State is a JSON file ($FAKE_ACCOUNTS); every call is logged
to $FAKE_ACCOUNTS.log, and what chpasswd and smbpasswd read on stdin to $FAKE_ACCOUNTS.stdin, so a test can see where a password went."""
import json
import os
import sys

STATE = os.environ['FAKE_ACCOUNTS']
cmd, args = os.path.basename(sys.argv[0]), sys.argv[1:]
with open(STATE) as f:
    st = json.load(f)
users, groups, smb = st['users'], st['groups'], st['smb']
sudo_rules = st.get('sudo', {})        # username -> a rule `sudo -l -U` lists, as an LDAP or sssd rule would be
with open(STATE + '.log', 'a') as f:
    f.write(' '.join([cmd, *args]) + '\n')


def save():
    with open(STATE, 'w') as f:
        json.dump(st, f)


def stdin_log(text):
    with open(STATE + '.stdin', 'a') as f:
        f.write(f'{cmd}: {text!r}\n')


def opt(flag):
    return args[args.index(flag) + 1] if flag in args else None


def member_of(u):
    return [users[u]['group']] + [g for g, v in groups.items() if u in v['members'] and g != users[u]['group']]


def gid(g):
    return groups[g]['gid']


def free(start, taken):
    n = start
    while n in taken:
        n += 1
    return n


if cmd == 'id':
    u = args[-1]
    if u not in users:
        sys.exit(1)
    print(users[u]['uid'] if '-u' in args else ' '.join(member_of(u)) if '-nG' in args else f'uid={users[u]["uid"]}({u})')
elif cmd == 'getent':
    db, key = args
    if db == 'shadow':
        if key not in users:
            sys.exit(2)
        v = users[key]
        print(f'{key}:{"!" if v["status"] == "L" else ""}$6$x:20000:0:99999:7::{1 if v["expired"] else ""}:')
    elif db == 'passwd':
        for n, v in users.items():
            if key in (n, str(v['uid'])):
                print(f'{n}:x:{v["uid"]}:{gid(v["group"])}:{v["gecos"]}:/home/{n}:{v["shell"]}')
                break
        else:
            sys.exit(2)
    else:
        for n, v in groups.items():
            if key in (n, str(v['gid'])):
                print(f'{n}:x:{v["gid"]}:{",".join(v["members"])}')
                break
        else:
            sys.exit(2)
elif cmd == 'groupadd':
    g = args[-1]
    groups[g] = {'gid': int(opt('-g') or free(5000, {v['gid'] for v in groups.values()})), 'members': []}
    save()
elif cmd == 'useradd':
    u = args[-1]
    uid = int(opt('-u') or free(1000, {v['uid'] for v in users.values()}))
    g = opt('-g')
    if '-U' in args:
        groups[u] = {'gid': uid, 'members': []}
        g = u
    users[u] = {'uid': uid, 'group': g, 'shell': opt('-s'), 'gecos': opt('-c') or '', 'status': 'L', 'expired': False}
    save()
elif cmd == 'usermod':
    u = args[-1]
    if '-aG' in args:
        groups[opt('-aG')]['members'].append(u)
    if '-s' in args:
        users[u]['shell'] = opt('-s')
    if '-c' in args:
        users[u]['gecos'] = opt('-c')
    if '-L' in args:
        users[u]['status'] = 'L'
    if '-U' in args:
        users[u]['status'] = 'P'
    if '-e' in args:
        users[u]['expired'] = opt('-e') != ''
    save()
elif cmd == 'gpasswd':
    groups[args[2]]['members'].remove(args[1])
    save()
elif cmd == 'userdel':
    del users[args[-1]]
    save()
elif cmd == 'chpasswd':
    line = sys.stdin.read()
    stdin_log(line)
    u = line.split(':', 1)[0]
    users[u]['status'] = 'P'
    save()
elif cmd == 'passwd':
    u = args[-1]
    if '-S' in args:
        print(f'{u} {users[u]["status"]} 2026-12-10 0 99999 7 -1')
    elif '-l' in args:
        users[u]['status'] = 'L'
        save()
elif cmd == 'smbpasswd':
    u = args[-1]
    if '-a' in args:
        stdin_log(sys.stdin.read())
        smb[u] = 'enabled'
    elif '-x' in args:
        smb.pop(u, None)
    elif '-d' in args:
        smb[u] = 'disabled'
    elif '-e' in args:
        smb[u] = 'enabled'
    save()
elif cmd == 'pdbedit':
    if '-v' in args:
        u = opt('-u')
        if u not in smb:
            sys.exit(255)
        print(f'Unix username:        {u}\nAccount Flags:        [{"D" if smb[u] == "disabled" else ""}U          ]')
    else:
        for u in smb:
            print(f'{u}:{users.get(u, {}).get("uid", 0)}:')
elif cmd == 'sudo':
    if args[:2] != ['-n', '-l'] or '-U' not in args:
        sys.exit(f'fake_accounts: sudo is faked for -n -l -U only, not {args}')
    u = opt('-U')
    if u in sudo_rules:
        print(f'User {u} may run the following commands on fake:\n    {sudo_rules[u]}')
    else:
        print(f'User {u} is not allowed to run sudo on fake.')
elif cmd == 'pkill':
    pass
else:
    sys.exit(f'fake_accounts: no fake for {cmd}')
