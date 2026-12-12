# A shared JupyterHub for a course

Some students' laptops are too slow for the course environment, or the install won't work on them. They can use a shared JupyterHub: a server where each student gets their own JupyterLab in the browser. It has the same packages as the laptop install and the AI-TA tutor panel.

This guide sets one up with **The Littlest JupyterHub (TLJH)** on a single Compute Engine VM. TLJH suits a few dozen users on one machine. The instructor deploys and runs it; AI-TA needs nothing from the hub except the panel installed in it.

The examples use the CP260 course: environment `cp260-2027` from the starter repository's `environment.yml`, kernel `cp260-2027` shown as "CP260 (2027)", GitHub organisation `cp260-2027-perception`. Replace them with your course's values. The course's kernel name must match the course environment in AI-TA (console: *Course → Settings → Python environment*), because released notebooks ask for that kernel.

**How the pieces fit:**
- TLJH's **user environment** (`/opt/tljh/user`) runs each student's JupyterLab. The AI-TA panel and the Git panel go there, because the panel's server part runs inside JupyterLab.
- The **course environment** (`/opt/cp260-2027`) is built from the course's `environment.yml` and registered as the `cp260-2027` kernel. Notebooks run in it.
- **Students sign in with GitHub.** Only the usernames you list can sign in.
- Each student has a home directory on the VM's disk for their repository and data.

---

## 1. Size and create the VM

**Size.** One student running a lab typically needs 1–2 GB of RAM; Open3D and large point clouds need more. Not everyone is active at once.
- For up to about 15 active students: `e2-standard-8` (8 vCPUs, 32 GB).
- For more: `e2-highmem-8` (64 GB), or a second hub.
- Disk: 100 GB `pd-balanced` covers the system, the environment (about 4 GB) and homes of a few GB each.

Check the price in the Google Cloud pricing calculator for your region. You pay for the VM only while it runs (the disk always), so stop it when the course isn't using it (step 8).

```bash
export PROJECT_ID=ai-ta-486602 REGION=asia-south1 ZONE=asia-south1-a HUB=cp260-hub

# A fixed address, so the DNS name and the GitHub callback stay valid.
gcloud compute addresses create $HUB-ip --region $REGION --project $PROJECT_ID
HUB_IP=$(gcloud compute addresses describe $HUB-ip --region $REGION --project $PROJECT_ID --format='value(address)')

gcloud compute instances create $HUB --project $PROJECT_ID --zone $ZONE \
  --machine-type e2-standard-8 \
  --image-family ubuntu-2404-lts-amd64 --image-project ubuntu-os-cloud \
  --boot-disk-size 100GB --boot-disk-type pd-balanced \
  --address $HUB_IP --tags $HUB \
  --no-service-account --no-scopes      # students run code here: give the VM no cloud permissions

# Web traffic to this VM only (port 80 is needed for the Let's Encrypt check).
gcloud compute firewall-rules create $HUB-web --project $PROJECT_ID \
  --allow tcp:80,tcp:443 --target-tags $HUB
```

TLJH supports Ubuntu and Debian LTS releases; check the [requirements](https://tljh.jupyter.org/en/latest/topic/requirements.html) before choosing a newer image.

**A name for the hub.** HTTPS needs a DNS name pointing at `$HUB_IP`. For example, add an A record `hub.cp260.example.edu` with your department. Without one, `<ip-with-dashes>.sslip.io` (for example `34-100-1-2.sslip.io`) resolves to the IP and works with Let's Encrypt.

## 2. Install TLJH

SSH in (`gcloud compute ssh $HUB --zone $ZONE --project $PROJECT_ID`), then:

```bash
sudo apt update && sudo apt install -y python3 python3-dev git curl
curl -L https://tljh.jupyter.org/bootstrap.py | sudo -E python3 - --admin hubadmin:'<a long password>' --show-progress-page
```

After a few minutes, open `http://$HUB_IP` and sign in as `hubadmin`. This local admin is for setup only. Step 4 switches sign-in to GitHub.

**JupyterLab 4.** Open a terminal in JupyterLab (*File → New → Terminal*) and check the version: `jupyter lab --version`. The AI-TA panel needs JupyterLab 4; step 3 upgrades it if needed.

## 3. Install the panel and the course environment

In the JupyterLab terminal as `hubadmin` (`sudo -E` installs into the user environment):

```bash
# JupyterLab side: the AI-TA panel and the Git panel, for every user.
sudo -E pip install -U jupyterlab-aita jupyterlab-git
jupyter labextension list | grep -E "aita|git"            # both "enabled OK"
jupyter server extension list 2>&1 | grep jupyterlab_aita  # "enabled"

# The course environment, from the starter repository (the hub needs read access:
# use a public copy of environment.yml, or `gh auth login` first for a private repo).
git clone https://github.com/cp260-2027-perception/cp260-2027-starter.git /tmp/starter
grep -v -- "- -e \." /tmp/starter/environment.yml > /tmp/starter/hub-env.yml   # each student installs their own package
sudo -E conda env create -p /opt/cp260-2027 -f /tmp/starter/hub-env.yml           # in /tmp/starter, so ./course-settings is found

# The course's JupyterLab settings (the Git panel keeps notebook outputs on disk), for the hub's JupyterLab.
sudo -E pip install /tmp/starter/course-settings

# Register it as the course kernel for all users.
sudo /opt/cp260-2027/bin/python -m ipykernel install --prefix /opt/tljh/user \
  --name cp260-2027 --display-name "CP260 (2027)"
```

The `-e .` line in the course `environment.yml` installs the student's own package from their repository. On the hub, each student does that once in their own repository (section 7).

If `conda` is not found, use `/opt/tljh/user/bin/conda` (or `mamba`). Open3D and OpenCV need system libraries; on a plain Ubuntu image install them once: `sudo apt install -y libgl1 libegl1 libgomp1 libx11-6 libusb-1.0-0`.

**Preset the panel to the course** (optional; notebooks downloaded from AI-TA already carry the server and course). This helps for notebooks that don't, such as lecture notebooks:

```bash
sudo mkdir -p /opt/tljh/user/share/jupyter/lab/settings
sudo tee /opt/tljh/user/share/jupyter/lab/settings/overrides.json > /dev/null <<'EOF'
{ "jupyterlab-aita:plugin": { "server": "https://ai-ta.example.org", "course": "iisc2027cp260" } }
EOF
```

Use the AI-TA server address and course handle shown in the console.

## 4. Sign-in with GitHub, for the class only

Classroom50 gives students their repositories, so they already have GitHub accounts.

1. **OAuth app.** In GitHub, go to the organisation's *Settings → Developer settings → OAuth Apps → New OAuth App*:
   - Homepage URL: `https://hub.cp260.example.edu`;
   - Authorization callback URL: `https://hub.cp260.example.edu/hub/oauth_callback`.

   Generate a client secret.
2. **On the hub:**

   ```bash
   sudo tljh-config set auth.GitHubOAuthenticator.client_id '<client id>'
   sudo tljh-config set auth.GitHubOAuthenticator.client_secret '<client secret>'
   sudo tljh-config set auth.GitHubOAuthenticator.oauth_callback_url 'https://hub.cp260.example.edu/hub/oauth_callback'
   sudo tljh-config set auth.type github
   sudo tljh-config add-item users.admin <your-github-username>
   sudo tljh-config add-item users.allowed <a-student-github-username>   # once per student and TA
   sudo tljh-config reload
   ```

   **Who may sign in.** Only usernames in `users.allowed` (and admins) can sign in. Classroom50 makes students members of the organisation, but so are TAs and anyone else you invite, and membership on its student team is secret; list the students and TAs instead. To add many at once, use a loop over a file of usernames:

   ```bash
   while read u; do sudo tljh-config add-item users.allowed "$u"; done < usernames.txt
   sudo tljh-config reload
   ```

   Classroom50 keeps the roster in the organisation's `classroom50` repository, at `<classroom>/roster.csv`; its `username` column gives the usernames.

Do step 5 (HTTPS) before giving students the address. The callback URL above assumes HTTPS.

Google sign-in works too (`GoogleOAuthenticator`, limited to your institution's domain); see the TLJH authentication guides. Use one sign-in method per hub: a student's hub account is tied to it.

## 5. HTTPS

```bash
sudo tljh-config set https.enabled true
sudo tljh-config set https.letsencrypt.email you@example.edu
sudo tljh-config add-item https.letsencrypt.domains hub.cp260.example.edu
sudo tljh-config reload proxy
```

## 6. Limits

So that one student can't slow everyone down:

```bash
sudo tljh-config set limits.memory 4G     # per user
sudo tljh-config set limits.cpu 2         # per user, in cores
sudo tljh-config set services.cull.timeout 3600   # stop servers idle for an hour (their files stay)
sudo tljh-config reload
```

The idle limit frees memory from forgotten tabs. Saved work is never lost: the student's home stays, and their server starts again at the next sign-in.

## 7. What students do

Put this on the course page (it fits the AI-TA course description), with the hub address:

1. Open `https://hub.cp260.example.edu` and sign in with GitHub.
2. Open a terminal (*File → New → Terminal*) and get your repository once:

   ```bash
   echo 'export PATH=/opt/cp260-2027/bin:$PATH' >> ~/.bashrc && source ~/.bashrc   # the course tools
   gh auth login        # GitHub.com → HTTPS → Login with a web browser
   git clone https://github.com/cp260-2027-perception/<your-repository>.git
   cd <your-repository>
   python -m pip install --user -e .          # your own package, for the CP260 kernel
   nbstripout --install
   ```
3. Download lab notebooks from the AI-TA course page and upload them into your repository's `labs/` folder (drag them into the file browser). Open one: it runs in the **CP260 (2027)** kernel. The tutor is the speech-bubble tab on the right. Sign in there once a day.
4. Commit and push from the Git panel at the end of each session, as on a laptop.

**Phone data on the hub.** Pulling from phyphox doesn't work, because the hub can't reach a phone on campus Wi-Fi. Record on the phone and upload the file (phyphox and Sensor Logger both export CSV), or use the sample data a lab provides.

## 8. Running it through the term

- **Stopping and starting.** Stop the VM when it isn't needed (`gcloud compute instances stop $HUB --zone $ZONE`). Homes and settings stay on the disk. An [instance schedule](https://cloud.google.com/compute/docs/instances/schedule-instance-start-stop) can start it before lab hours and stop it at night.
- **Backups.** Take a disk snapshot weekly, and before any upgrade:

  ```bash
  gcloud compute disks snapshot $HUB --zone $ZONE --snapshot-names $HUB-$(date +%F)
  ```

  A snapshot schedule can do this automatically. Students' repositories on GitHub are a second copy of their work.
- **Course packages change.** Pull the starter repository, then update the environment and tell students to restart their kernel:

  ```bash
  sudo -E conda env update -p /opt/cp260-2027 -f /tmp/cp260-env.yml --prune
  ```

- **A new panel release.** If the AI-TA panel says it needs a newer version, run `sudo -E pip install -U jupyterlab-aita` and ask students to restart their server (*File → Hub Control Panel → Stop My Server*, then start it).
- **Watching load.** `htop` on the VM; the Cloud Console's VM monitoring page shows CPU and memory over time.
- **End of term.** Tell students to push their work, take a final snapshot, then delete the VM, the address and the firewall rule (and, later, the snapshots).

## Notes

- **Security.** Students run arbitrary code on the hub, as their own Linux user. Keep it for the course only: no credentials or data from elsewhere on the VM, and no service account with broad permissions. Step 1 creates the VM without a service account for that reason.
- **AI-TA tokens.** The panel keeps each student's AI-TA sign-in in their home (`~/.config/aita/credentials.json`), readable only by them.
- **Per-course hub images** (repo2docker, a hub profile per course) and an `aita setup` command for laptops are later work (IMPLEMENTATION_PLAN, 8e).
