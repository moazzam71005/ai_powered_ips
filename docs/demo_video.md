# Recording the demo video

The video is our backup: we play it if the live demo fails. It should show the
real system stopping a real attack, in **2 to 3 minutes**.

## 1. Get ready

**Which laptop?** Moazzam's is already set up. To use your own (Windows with Ubuntu in WSL):

1. In Ubuntu, run `zcat /proc/config.gz | grep NFT_QUEUE`. If it says `is not set`, run
   `wsl --update` and then `wsl --shutdown` in PowerShell, and check again. If it still
   says that, the IPS cannot run there, so use Moazzam's laptop.
2. Get the latest `main` from GitHub, then run these in Ubuntu, in the project folder:
   ```bash
   sudo bash scripts/setup_ubuntu.sh
   sudo bash lab/setup.sh
   ```
3. Put Hassan's `model.joblib` in the `data` folder. It is not on GitHub, so ask Hassan for it.

**Set up the screen**

- Turn on Do Not Disturb and close anything private.
- Double-click `SentinelAI.bat`. It opens a menu window and the dashboard in the browser.
  If the browser does not open, go to http://127.0.0.1:5000.
- Put the dashboard on the left (about two thirds) and the menu on the right. Make the menu text
  bigger with `Ctrl` and `+`.
- Do one full practice run, then press `q` and start again so the dashboard is clean.

**Recorder:** OBS Studio (free), Display Capture, 1920×1080, 30 fps, saved as MP4. The Windows
recorder (`Win+G`) records only one window, so it is not enough here.

## 2. What to record

Speak slowly, or record without sound and add captions. Wait for the dashboard to change before moving on.

| Time | Do this | The screen shows | Say this |
|---|---|---|---|
| 0:00 | Nothing | **All clear**, Engine running | "This is SentinelAI. A normal user is browsing our website, and nothing is blocked." |
| 0:15 | Click **Detect only**, then press `1` | **Port scan detected** | "An attacker scans the server for open ports. In detect-only mode we get an alert, but the attack is let through." |
| 0:50 | Wait about 25 s for the scan to end. Click **Block**, then press `1` | **Port scan blocked** | "Now the same attack in block mode. The AI recognises it, and the attacker is cut off." |
| 1:05 | Point at the blocked source, then the chart | Reasons, confidence, orange "dropped" line | "Here is why it was blocked, and how sure the AI is. Orange is traffic the firewall is dropping." |
| 1:20 | Press `5` | Attacker: gets NOTHING. Normal user: gets the page | "The attacker can no longer open the website. The normal user still can." |
| 1:35 | Press `2` | **SYN flood blocked**, orange line rises | "A SYN flood tries to overload the server. It is blocked too." |
| 1:55 | Press `3` | **Password guessing blocked** (can take a few seconds) | "Here someone is guessing passwords." |
| 2:15 | Click **Unblock** | The source leaves the blocked list | "A person always has the last word and can release a computer." |
| 2:25 | Scroll down to the list of alerts | All the attacks | "SentinelAI learned to recognise attacks from how they behave." |

Then stop recording and press `q` in the menu.

After you click **Unblock**, the attacker may be blocked again if the attack is still running. That is
correct. Press `6` first to stop the attack if you want the list to stay empty.

## 3. Check before you share it

- [ ] 2 to 3 minutes long, and the text is readable in full screen
- [ ] The yellow **Simulated data** badge is **not** on screen (this must be the real IPS)
- [ ] A detected attack, a blocked attack and the proof (`5`) are all visible
- [ ] No private messages, tabs or notifications

Name it `SentinelAI_Demo.mp4` and share it through the group drive, **not** GitHub (it is too large).
Copy it onto the presentation laptop and play it once there. Then tick "Record the backup demo video" in
[TEAM.md](../TEAM.md).

## If something goes wrong

| Problem | Fix |
|---|---|
| "already running" | Close the other IPS and dashboard windows, or press `Ctrl+C` in them |
| "Put Hassan's model.joblib in the data folder first" | Step 3 above |
| "Not installed yet" | Run the two setup commands above |
| "The IPS did not start" | Check `NFT_QUEUE` as in step 1 above |
| Anything else | Press `q`, start again, and send Moazzam a screenshot of the menu window |
