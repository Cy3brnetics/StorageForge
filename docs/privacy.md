# Privacy and personal data

StorageForge runs on a machine you own and keeps everything it learns in its own database there. It sends nothing to its authors and
calls nothing outside your network on its own: there is no telemetry, no analytics, no crash reporting, and the release check and every
alert channel stay off until you set them up ([Operations](operations.md)).

So **you are the controller** of any personal data it holds, in the GDPR's sense, and its authors never see it. This page lists what it
stores, for how long, and what you may need to think about. It is a description of the software, not legal advice, and using StorageForge
does not by itself make you compliant with the GDPR or any other law.

## What it stores

| What | Where it comes from | Holds personal data? | Kept |
| :--- | :--- | :--- | :--- |
| **Web accounts** | Made by an admin | A username and a password hash (scrypt) | Until the account is removed |
| **Audit log** | Every action in the web UI, the API and the CLI | The account that acted; for actions with no account signed in (enrolment, a refused invite link), the client's IP address | **For good.** It is a hash chain: removing a row breaks it, which is the point. Keep that in mind before you let people enrol from addresses that identify them |
| **The file index** | Scans | File and folder names and paths, including home folders, which often contain people's names | Replaced by each scan; old scans as the history settings say |
| **Host logs** | Scans and the agent read each host's journal | Whatever the hosts log: user names, IP addresses, commands | 30 days (`STORAGEFORGE_LOG_KEEP_DAYS`), at most 500,000 lines per host; counts per 5 minutes for 400 days (`STORAGEFORGE_LOG_COUNT_KEEP_DAYS`) |
| **Console recordings** | The web console, when recording is turned on | Everything typed and shown in a session | **Off by default.** When on, 90 days, or as set under Console |
| **Share activity** (ransomware defence) | The sentinel on a share host | Which SMB client address touched a decoy or wrote at an unusual rate | As set in the Security policy |
| **Network dashboard samples** | Readings of devices | Client counts, not identities | 30 days |
| **The server's error log** | The web server | The client IP address, method and path of failed requests | As your container log settings keep it |

Host user accounts managed from StorageForge (where that feature is installed) hold user names and group memberships, never passwords.

## Things to decide before you turn them on

- **Console recordings and share-activity monitoring watch people.** In many EU countries, monitoring employees needs a legal basis, telling
  the people concerned, and sometimes the works council's agreement. These features are off or disarmed by default for that reason.
- **The MCP server** (on the `mcp` branch) lets an AI assistant read the index. Whatever it reads goes to the provider that runs that
  assistant. Decide which provider and which account may use it before you enable it.
- **Tailscale.** The optional Tailscale sidecar starts `tailscaled` with `--no-logs-no-support`, so it does not upload its logs to
  Tailscale. The coordination server Tailscale (or your Headscale) runs still learns your nodes' names and addresses.
- **Platform connections and alert channels** (PagerDuty, ntfy, webhooks, SMS) send what an alert says to that service. Alerts name hosts
  and paths, not people, but check yours.

## Rights requests

To answer a request from a person about their data: search the index for their name and home folder, look at the host logs for the
period, and export the audit log (`storageforge-index audit tail --limit 100000 --format json`) to pick out their account's rows. To erase: remove their account, prune or rescan
the hosts that held their files, and lower the log retention. The audit log keeps its rows; that is usually covered by the legal
obligation to keep a record of who changed what, but decide it for your case.
