# Secrets for plan steps

*New in 0.5.9. Built, not lab-tested: its lab checks (tier 25) are written and have not run.*

Some plan steps need a secret on the host they run on: a password a service reads, an API token, a WireGuard key, an auth key that joins a private network. StorageForge keeps these in its vault, makes new ones for you, brings them to the host when a plan is applied, and changes them everywhere they went when you rotate them. A value is shown to you once, when it is made or rotated, and never again.

The rules, which the tests check for every value:

- A secret is never on a command line, in a plan, a generated script, an Ansible playbook, a deploy's output, a log line or an audit row.
- The database holds it only as ciphertext, sealed as the vault's SSH keys are, inside the [key enclave](security.md#key-enclave) when one is configured.
- A secret with a policy is released only for the steps, hosts or platforms the policy names.

## Making a secret

**Keys → Secrets for plan steps → Make a secret**, or on the command line:

```sh
storageforge-index vault secret-generate grafana-admin --kind password --length 24 --step secret-file --for-host nas-01
```

| Kind | Made of | Length |
| :--- | :--- | :--- |
| `password` | letters, digits and `- _ . , : + = @ %`, at least one of each | 24 (12 to 128) |
| `token` | letters and digits | 40 (16 to 256) |
| `hex` | `0` to `9` and `a` to `f` | 64 (16 to 256) |
| `pin` | digits | 8 (6 to 32) |
| `wireguard` | a WireGuard private key: 32 random bytes in base64, as `wg genkey` prints | 44 |

Values come from the operating system's random source. A password leaves out every character a shell, a URL, an INI or a YAML file would read as syntax: no quotes, `$`, `#`, `\` or spaces.

The value is in the answer to that request, and only there. The page shows it with a Copy button until you hide it or the list is loaded again. The command prints it to standard output and everything else to standard error, so `> file` keeps only the value. Nothing lists it again: not the page, not `vault secret-list`, not the API.

A secret you already have (a Tailscale auth key, a Cloudflare token) is stored with `vault secret-add NAME`, one line on standard input, as before, or on the page by pasting it into *Or supply your own value*. With `--lines` it may be up to 32 lines and 4096 bytes, for the config lines of an rclone remote ([Network filesystems](network-filesystems.md)); the page's box keeps line breaks, and a value with line breaks is stored with its lines. It reaches the host line for line. It is listed as *given by a person* (*several lines* for one stored with its lines), and the page never shows it back. Storing under the name of a secret replaces it, under the policy the command names. Secrets, device credentials and the tokens of API connections share one set of names in the vault: `secret-add` and `headscale-key` refuse a name that one of the other two holds, and say which.

The policy options are the ones `vault secret-policy` takes: `--step`, `--for-host`, `--platform` and `--sensitive` (with the key enclave, each release takes a [step-up](security.md#key-enclave)). Without any, the secret is released for any named step or host.

To change a stored secret's policy later, use **Policy…** on its row (the form holds the policy it has now; clear every field to take it off) or `vault secret-policy NAME` with the new options, or `--none`. The policy is sealed with the value, so the value is released once, under the policy it has, and sealed again under the new one: with the key enclave that release is in the audit log, and a sensitive secret takes a step-up first. How and when the secret was made, and when it was last rotated, stay as they were. The change is audited as `secret.policy` (`vault.secret_policy` from the command line).

## How a step gets it

A step names the secret in its form (the `secret` field of `tailscale`, `netbird`, `openziti`, `cloudflare-tunnel`, `pangolin-site` and `secret-file`). When the plan is **applied** from StorageForge:

1. When the run on that host starts, and not before, StorageForge releases each secret the plan's steps on that host name, for that host and that step. With the key enclave, the enclave checks the policy, takes a step-up for a sensitive secret, limits how often one secret leaves (60 times a minute), and writes the release into the audit log itself.
2. The values go to the host on the signed runner's standard input, after the signed request, as base64 lines. They are not part of what is signed, so they are not in the request either.
3. The plan's script, started with `--secrets-stdin`, writes each to `/run/storageforge/secrets/NAME` before its first step: `/run` is memory, the folder is mode 700, the file mode 600, and both are gone at reboot. `printf` is a shell builtin and `base64` reads a pipe, so the value is on no command line.
4. The step reads the file there, as it reads what `vault send-secret` writes. A backup job's deploy copies its repository key, and the credentials of a storage service, into the job's root-only files and then removes their copies under `/run/storageforge/secrets`, so one copy stays on the host; other steps' secrets are left as they were. For an append-only repository on another host, the repository key goes to that host as well, the same way, for the job that runs the retention there. A backup job whose key is released at each run keeps nothing on its host: the apply's job test brings the key and credentials once on the signed runner's standard input to make or open the repository, each run, check, dry run, snapshot listing, browse and restore brings them the same way, and `storageforge-job` keeps them in memory only, save a Google or rclone credential file, which goes into a folder of the run under `/run` that is removed when the run ends ([Plans and scripts](plans-and-scripts.md#data-moves)).

A secret the vault would not release (its policy names other hosts, it is marked sensitive and nobody stepped up, the vault is locked, it does not exist) is said in the run's output as a conflict on that host, with the reason, and the step that needed it stops there.

A report brings no secrets: it has nothing to compare them with, and needs none to say what it would do. A script you download and run yourself never reads its standard input either (run as `curl … | bash`, that would be the script itself): send the secret first with `vault send-secret NAME --host HOST`, which still works as before, or with **Send to host…** on the secret's row.

**Send to host…** writes the secret to `/run/storageforge/secrets/NAME` on the host you name (mode 600, in memory: gone at reboot), through a part file and a rename. It goes in a signed run with the host's deploy key, on the runner's standard input, so the host has to be set up for deploys and no login of yours is used; `vault send-secret` goes over your own SSH instead, for a host that is not. Either way the secret is released for that host and the step you name (`send-secret` unless you name one, such as `secret-file`), so a policy that names other hosts or steps refuses it before anything is sent, and the delivery is recorded so a rotation sends the next value there. Sending takes `deploy.apply` as well as `keys.manage`, as rotating does, and is audited as `secret.send`.

Where each secret went is recorded (`secret_deliveries`): the host, the step, how (a plan, `plan-hash` for a cloud-init template's password sent as its hash only, `plan-repokey` for the repository key of a restore test or a backup job, `run-repokey` and `run` for the key and a credential of a backup job released at each run, recorded at most once a day and never in place of another record, `send-secret` or a rotation) and when. The list shows it.

### The secret-file step

`secret-file` writes a secret to a file a service reads: `/etc/grafana/admin-password` for Grafana, a password file for a database container. It names the secret, the file, its owner and group, and its mode (0600 unless said). It copies the file under `/run` through a temporary file in the same folder and a rename, and only when what is there differs or the owner or mode are not what the step says. `state: absent` removes the file.

The file holds the secret in the clear for whoever can read it: its owner and mode are what protect it. The check warns when the mode lets every account read it, and refuses a path under `/run/storageforge` or a few system files.

### In a cloud-init template

[Cloud-init templates](cloud-init-templates.md#secrets) has what each system allows and what stays where. This section is how the vault side works.

A cloud-init template can name a vault secret for a user's password (`password_secret`) or for a file's contents (`content_secret` in place of its text). The template editor on the Workloads page offers each as a list of the vault's secret names and has no box for a value (see [Workloads page](workloads-page.md)). The template holds the name only: its preview shows `<vault secret NAME, hashed at deploy>`, and no plan, script, export or audit row holds the value. A password's secret name follows the usual 64-character limit. Generated hashes use the reserved filename `.crypt.NAME`.

When a `vm-create` step with such a template is applied from StorageForge, each secret is released for that host and the step `vm-create` as above. A file's secret goes to the host as itself and is written into the seed in base64, byte for byte the stored value, as a file of mode 0600. A password is hashed in the controller (SHA-512 crypt with a fresh salt) and only the hash goes to the host, as `/run/storageforge/secrets/.crypt.NAME`: the cleartext never reaches the hypervisor. The seed ISO is root's alone on the libvirt host, and in the new VM what the seed held stays in `/var/lib/cloud` (root only). A secret's release is checked against the step kind, so one released to `vm-create` on a host is released to every `vm-create` step there: give it a policy that names the host. The plan check says what an apply would release, and a secret that is not in the vault stops the step.

To run such a step's script on its own (downloaded, or the Ansible export), send each secret first with `vault send-secret NAME --host HOST --step vm-create`. That writes the cleartext, so the script hashes a password on the host with `openssl passwd -6`, reading it from the file on its standard input (a redirection, never the command line); without openssl the step stops with a conflict. A hash an earlier apply left in `/run/storageforge/secrets/.crypt.NAME` stays there until reboot; the script uses it only when it is newer than the cleartext `NAME`, so a value you send with `vault send-secret` after the apply, or after a rotation, is the one the new VM gets. After upgrading, apply the plan again or send the secret before using a freshly exported script. Fresh scripts ignore hashes written under the old `NAME.crypt` convention. The Terraform and OpenTofu export holds no secret: it leaves those parts out (the account then has a password nobody knows).

Incus, Proxmox VE and Xen Orchestra refuse a template that names a secret, with the reason: Incus keeps an instance's cloud-init in its config, which anyone who may read the instance reads; Proxmox's own options take a password only on the command line, and who can read a Proxmox snippet is not proven yet; Xen Orchestra keeps the cloud config on a disk anyone who may read the VM reads.

## Rotating

**Rotate** on the page, or `vault secret-rotate NAME` (a dry run) and `vault secret-rotate NAME --apply`. It works like `rotate` for SSH keys:

1. A new value of the same kind and length is made.
2. Each host the secret was delivered to gets it in a signed run, into `/run/storageforge/secrets/NAME.next`, beside the old one. A host where the step already removed the file (`tailscale` and `netbird` do once they have joined) has nothing to replace and says so. A host that got a cloud-init template's password as its hash only (`plan-hash`) is sent nothing, so the new cleartext never reaches it and it need not be set up for deploys; it keeps `.crypt.NAME`, the old value's hash, until reboot or the next apply from StorageForge; a script run there on its own uses the new value once `vault send-secret` has written it.
3. Only when every host has it is the vault's value replaced, and then each host moves `NAME.next` over `NAME`.
4. If one host does not take it, the hosts that did have `NAME.next` removed, the vault keeps the old value, and nothing changed anywhere.
5. On a host where a backup job holds the secret as a storage credential, the job reads its own files, not `/run`, and its deploy removed the copy there. So the new value is staged for it all the same, and after the move a third signed run, `reload-secrets`, writes it into the job's files: its own line of `/etc/storageforge/jobs/ID.env` (the other lines stay as they are), or `ID.gcs.json` or `ID.rclone.conf` whole. Then the copy under `/run` is removed again, so one copy stays on the host. For a Kopia job its connection file goes too, since it holds the old credential, and the next run connects with the new one. The dry run lists those jobs under their host. When a job cannot take it (its file is gone, or the value is more than one line for the env file), the result names its host and says to apply its Moves plan again, and the output of that host's `reload-secrets` run names the job: the vault and `/run` hold the new value, and applying the job's Moves plan again brings it to the job. Not lab-tested.

6. A file a `secret-file` step wrote is replaced with the rest. An apply with that step records the file, its owner and mode as it releases the secret (an apply whose step removes the file forgets it, and removing the secret forgets them all). The dry run lists those files under their host. The stage run writes `PATH.sf-next` beside each with the step's owner and mode, the commit run moves it over `PATH` when it moves `NAME.next`, and a rotation that stops removes it again, so the file holds the old value or the new one and never a part. A file that is no longer there is said in the result and not made again. A host whose copy under `/run` is gone (a reboot) still has its files replaced.

A credential a backup job has released at each run (`run`) is not sent anywhere by a rotation: nothing of it stays on the host, and the job's next run takes the new value from the vault. The dry run says so for that host.

A repository key is never rotated ([Backup jobs](backup-jobs.md#rotation)). A secret a `restore-test` or `backup` step uses as its repository key (`plan-repokey`, or `run-repokey` for a key released at each run) blocks the rotation before anything is sent, and the vault keeps its value, even after the same secret is sent to that host another way (`vault send-secret`, which records a repository key itself with `--step restore-test`, or with `--step backup` unless a backup job on that host holds the secret as a storage credential, or a cloud-init password): the repository accepts only the password it was made with, and the restore test or backup job keeps its own copy of the key, so a new value in the vault would open nothing. Change a repository's password with its tool (`restic key passwd`, `borg key change-passphrase`, `kopia repository change-password`), then store the new password with `vault secret-add` and apply the plan again.

A WireGuard preshared key is never rotated here either. One is made with its SFNet pair, its Toolbox peer, or its network-workbench peer (**New WireGuard Peer**, for a device or a Linux host), as kind `wireguard-psk` (keys an earlier release made are kind `wireguard`, named `sfnet-psk-*` or `wg-psk-*`). Nothing else makes one: `POST /api/keys/secrets` with kind `wireguard-psk` is refused (400), with the kinds a person may make, since a key held to no peer could never change. A new value in place would reach `/run` on each host and never `wg`, so the two ends of the tunnel would disagree, and a peer device could never get it. The dry run says what to do instead, and the rotation is refused before anything is sent, as is a value added under its name (**Add** with a value, `POST /api/keys/secrets`, `vault secret-add`), which would replace the key in the vault and drop its kind: **New preshared keys** on the network page (`POST /api/sfnet/psk`) for an SFNet pair, which makes a new key and stages both ends, or the peer added again: for a network device, **New WireGuard Peer** in the network workbench, which makes a new key and shows it once for the peer, then the change applied to the device; for a host, **Add a peer** in the Toolbox (or **New WireGuard Peer**, where the network workbench added it), which makes a new key, sets it on the host and shows it once for the peer device.

The new value is shown once, as when the secret was made. A host that cannot be reached by a signed run (not set up for deploys) blocks the rotation before anything is sent, and the dry run says which. A rotation takes `deploy.apply` as well as `keys.manage`, since it runs as root on each host.

What a rotation does not do: tell the service that uses the secret. A service that read the old value at start keeps it until it reads the file again. A secret a person gave is rotated with the new value on standard input: `vault secret-rotate NAME --apply --given`, with `--lines` as well for a secret of several lines. On the page, **Rotate** asks for it in a box that keeps line breaks, with *The value has several lines* ticked for a secret given with lines. A secret given with several lines takes a one-line value only with `--lines` or that box ticked, so a value whose line breaks were lost on the way is refused before anything is sent.

## Removing

**Remove** on the page (type the name to confirm), or `vault secret-remove NAME`. The secret and the record of where it went are deleted. Copies on hosts are under `/run` and go at their next reboot; a file a `secret-file` step wrote stays until a step with `state: absent` removes it.

## What the web app can and cannot get

The web app is the part of StorageForge most exposed: it faces the browser. What it can do with the secret store:

- **It can make a secret** and sees the value for that one request, because it is the one that shows it to you.
- **It can have a secret released for a named host and step,** when a plan is applied or a secret rotated, and the value passes through its memory on its way to the runner's standard input. With the key enclave, every such release is an entry of the audit log that the enclave signed, the policy is checked inside the enclave, a sensitive secret takes a step-up the enclave checks itself, and each secret leaves at most 60 times a minute. A web app taken over could ask for releases within those limits, and each would be written up.
- **It cannot list or read a value back** through any route: no API answer after the one that made or rotated it holds one.
- **With the key enclave, it never holds the key that opens the vault.** It cannot open a secret without asking the enclave, cannot change a secret's policy without the secret failing to open (the policy is sealed with it), and cannot release a secret into an audit log that was cut short.
- **Without the key enclave,** the web app holds the vault's key while it runs, as it does for the SSH keys, and could open any secret. The enclave is the layer that takes that away.

Secrets that existed before 0.5.9 (`vault secret-add`) are the same rows and work as before. The database keeps how each one was made (its kind, length and origin) beside it, in the clear, as its name is.

## Commands and routes

| Command | What it does |
| :--- | :--- |
| `vault secret-generate NAME [--kind K] [--length N] [--step S] [--for-host H] [--platform P] [--sensitive]` | make a secret and print it once |
| `vault secret-list` | names, kinds and where each went: never a value |
| `vault secret-rotate NAME [--apply] [--given [--lines]]` | a dry run, or the rotation |
| `vault secret-remove NAME` | remove it and the record of where it went |
| `vault secret-add NAME [--lines]` | store a secret you have, one line on standard input, or up to 32 lines and 4096 bytes with `--lines` |
| `vault secret-policy NAME [...]` | show or change what it may be released for |
| `vault send-secret NAME --host HOST [--step S]` | write it to the host over SSH, for a script you run yourself |

The routes are in the [API reference](api-reference.md): `GET /api/keys/secrets`, `POST /api/keys/secrets`, `GET` and `POST /api/keys/secrets/<name>/rotate`, `PUT /api/keys/secrets/<name>/policy`, `POST /api/keys/secrets/<name>/send`, `DELETE /api/keys/secrets/<name>`.
