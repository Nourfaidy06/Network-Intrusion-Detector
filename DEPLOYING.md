# Running NIDS on Windows and Linux

The repository contains the trained model (`model.pt` and `preprocess.joblib`),
so the large training captures and generated datasets are not needed to run the
application. Use the files in `requirements.txt` for the desktop app. Training
dependencies are listed separately in `requirements-training.txt`.

## Run from source

Use Python 3.12 on both platforms for the supplied pinned dependencies.

### Windows PowerShell

```powershell
py -3.12 -m venv .venv
.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
python main.py
```

Live packet capture on Windows requires Npcap. Install Npcap on the VM and run
the application with permission to capture packets. PCAP replay does not need
live capture privileges.

### Linux

```bash
python3.12 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
python main.py
```

Live capture requires libpcap and permission to open packet sockets. On Debian
or Ubuntu, install `libpcap-dev`; run with `sudo` for a quick VM test. PCAP
replay does not need elevated privileges.

## Build a native package

PyInstaller must run on the operating system being packaged. The GitHub Actions
workflow builds a Windows folder package and an Ubuntu Linux folder package on
their respective runners. Run it from the repository's **Actions** tab using
the `Build desktop packages` workflow. Download the `nids-windows` or
`nids-linux` artifact from that workflow run.

These are unpacked application folders, not installers. Keep the entire folder
together when copying it to a VM. The model files and flow feature code are
bundled with the app. Reports and alert logs go to the user's application data
directory, outside the installation folder.

Linux builds target Ubuntu 22.04 and newer. They may not run on older Linux
distributions because native system libraries are not bundled.
