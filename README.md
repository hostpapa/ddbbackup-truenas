# Data Deposit Box for TrueNAS SCALE

Continuous, encrypted cloud backup of the datasets you choose on a TrueNAS
SCALE system. Files are restored as downloads from the Data Deposit Box web
portal.

- Image: `ghcr.io/hostpapa/ddbbackup-truenas`, one tag per version
- Install: [`docker-compose.yml`](../../releases/latest/download/docker-compose.yml)
  of the latest release, as a custom app
- Requires: TrueNAS SCALE 24.10 "Electric Eel" or later (x86_64), and a Data
  Deposit Box account
- Publisher: Data Deposit Box Inc., <https://datadepositbox.com/>
- Support: <https://datadepositbox.com/contact/>

Each version is a [release](../../releases) of this repository. The release
carries the image as `docker save` writes it, the version's
`docker-compose.yml`, and the source packages of the open-source packages in
it.

## Installing

1. **State folders.** Create two folders for the app's own files, for
   example `/mnt/tank/apps/ddbbackup/etc` and `/mnt/tank/apps/ddbbackup/logs`.
2. **Permissions.** The app runs as TrueNAS's built-in `apps` user (568), not
   root. In **Datasets**, give `apps` read access to each dataset to back up
   (an ACL entry for `apps` in the dataset's permissions): it needs that in
   every case. For the two state folders, give it write access the same
   way, or `chown -R 568:568` them.
3. **Install.** In **Apps → Discover Apps → ⋮ → Install via YAML**, enter
   `ddbbackup` as the name, and paste the latest release's
   [`docker-compose.yml`](../../releases/latest/download/docker-compose.yml)
   (each release carries its own). Change every `/mnt/tank/...` path to
   yours: the two state folders, and one entry under `/data` per dataset to
   back up. Save.
4. **Sign in.** Open `http://<your TrueNAS>:44883/` and sign in with your
   Data Deposit Box account. This registers the TrueNAS as a device on that
   account.
5. **Choose what to back up** in the Data Deposit Box web portal. Your
   datasets appear under `/data`.

The app's logs (**Apps → ddbbackup → Logs**) name any folder it can't write
or dataset it can't read.

## Updating

**Apps → ddbbackup → Edit**: change the version at the end of the `image:`
line to the new release's (or paste the `docker-compose.yml` from that
release, keeping your paths), then **Save**. TrueNAS pulls the new image and restarts the app. Its
state folders are kept, so the TrueNAS stays signed in as the same device.

## Restoring

Restore files from the Data Deposit Box web portal, as downloads. The app
reads your datasets read-only, so it doesn't restore files onto the TrueNAS
itself.

## Permissions and network

| What | Why |
|---|---|
| Runs as `apps` (568:568), never as root | TrueNAS's user for apps; it needs no more |
| Reads the datasets mounted under `/data`, read-only | The data to back up; the app can't change it |
| Writes only its two state folders | Its registration, backup selection, file index and logs |
| Port 44883/tcp, listening | The sign-in page (step 4) |
| Outbound HTTPS (443) | Backup with Data Deposit Box servers |

- **Port 44883/tcp** serves only the sign-in page and its images. It shows
  no files, folders or settings of the TrueNAS. Once the TrueNAS is signed
  in, the page sends the browser on to the Data Deposit Box web portal,
  which has its own sign-in. The page is plain HTTP: the account password
  crosses your local network unencrypted from your browser to the TrueNAS,
  and goes from the app to Data Deposit Box over HTTPS. It is not stored on
  the TrueNAS. Sign in from a network you trust.
- **Outbound HTTPS** to Data Deposit Box servers only: `service.acpana.com`
  (backup service), `connect.datadepositbox.com` (account check at sign-in),
  `datadepositbox.com` (current sign-in page), and the storage servers the
  service assigns to the account.
- Files are encrypted on the TrueNAS before upload.

## Uninstalling

Delete the app in **Apps**. Its state folders stay where you created them:
reinstalling with the same folders brings it back signed in as the same
device; delete them to start over. Neither touches your datasets or the
backups held by Data Deposit Box.

## Open-source software

The image is built from AlmaLinux 8 packages, which keep their own licences.
They are listed at <https://datadepositbox.com/open-source-licenses/>, and
each release here carries their source packages, with `image-packages.txt`,
which lists each package, its source package and its licence. The backup
agent itself is proprietary software of Data Deposit Box Inc., under the
[Terms of Service](https://datadepositbox.com/terms-of-service).
