# EZSecure

EZSecure is a free mobile app that puts a few basic security tools in one place and explains the results in plain words. We built it for regular people who don't know much about cybersecurity and don't want to pay for a big security suite.

It was made by Richard Hernandez, Yousef Malik, and Nansy Soriano for our capstone project (COMP/IT 499), with our adviser Dr. Reza Abdolee.

## What it does

- **Phishing scanner.** Paste a link and the app tells you if it looks like phishing. A trained Random Forest model reads only the text of the link (length, dots, dashes, digits, the ending like .com or .xyz, and so on) and gives it a risk score. A short list of well-known sites like Google and GitHub skips the model so they don't get flagged by mistake.
- **File scanner.** Pick a file, like something you downloaded, and the app checks it against VirusTotal. The file never leaves your phone. The app makes a short fingerprint of it (a SHA-256 hash) and sends only that. If antivirus engines already know the file, you get a verdict. If nobody has seen it before, the app says "not recognized," which does **not** mean it's safe.
- **Wi-Fi check.** Basic checks on your own connection, like speed, stability, and whether secure sites load. Phones don't let apps see other devices, so for a deeper look there is an optional scanner you run on a computer (see below).
- **Password vault.** Stores passwords on your phone, encrypted with AES-256-GCM. It has a password generator, a strength meter, a reuse check, and a breach check that never sends your full password anywhere. It locks itself after 3 minutes.
- **Explore.** Short, plain answers to questions like "What is phishing?" and "Is public Wi-Fi safe?"

## Try it

The app talks to our live server on Render, so you don't need to set up a server or any keys to try it.

1. Clone the project:
   ```
   git clone https://github.com/RichAPI/EZSecure.git
   cd EZSecure/EZSecureApp
   ```
2. Install the app's packages:
   ```
   npm install
   ```
   If you get a dependency error, run `npm install --legacy-peer-deps` instead.
3. Start it:
   ```
   npx expo start
   ```
   Press `w` to open it in your browser, or scan the QR code with Expo Go on your phone. (The app uses Expo SDK 58, so you need the current version of Expo Go.)

If Metro complains about an unknown module, stop it and run `npx expo start --clear`.

**Heads up:** the server is on a free plan, so the first scan after it's been idle can take up to a minute.

### How to test each tool

- **Phishing:** open the Phishing tab, paste a link, and tap Scan URL. Try `https://docs.google.com` (should be safe) and something like `http://paypal-secure-login.verify-account.xyz/update` (should be flagged).
- **File scanner:** open the Malware tab and tap Choose a file to scan. A normal file will usually show "no threats found" or "not recognized." To see a malware result, use the harmless EICAR test file from eicar.org. Antivirus engines treat it like a virus, so the app should say malware.
- **Wi-Fi:** open the Wi-Fi tab and run the check.
- **Vault:** create a master password, add an entry with the generator, lock it, unlock it, and try the breach check.

## Wi-Fi scanner (extra, for a computer)

The phone can't see other devices on your network, so the app's Wi-Fi tab only checks your own connection. We also wrote a small separate scanner, `local_scanner.py`, that can run on a computer on the same Wi-Fi. It looks for devices on the network, your router, and risky open ports (Telnet, Remote Desktop, and some common backdoor ports). Results are possible risks, not confirmed threats. It is not connected to the app yet. School and public Wi-Fi often hide devices from each other, so it may see nothing there, and you should only scan networks you own or have permission to scan.

## How it's put together

```
Phone app (React Native + Expo)
        |  HTTPS
        v
Flask server on Render  ->  phishing model, trusted-site list
        |
        v
VirusTotal (file fingerprints only)
```

The vault and the on-device Wi-Fi checks run entirely on the phone. Only a link you choose to scan, or the fingerprint of a file you choose to check, is ever sent to the server.

- `EZSecureApp/` is the mobile app.
- `api.py` is the Flask server (the `/scan` and `/file-scan` routes).
- `url_model.py` turns a link into 49 numbers and scores it.
- `phishing_url_model.joblib` is the trained phishing model.
- `trusted.py` is the list of well-known sites that skip the model.
- `local_scanner.py` is the optional Wi-Fi scanner for a computer.
- The other Python files in the repo (process, network, and file monitors, and the old training scripts) are from an earlier desktop prototype. They are not used by the app.

## How well does it work?

We tested the phishing scanner on websites it had never seen during training. When it says "possible phishing," it's right about 91% of the time. It wrongly flags about 6% of safe links, and it caught 74% of 300 brand new phishing links from OpenPhish. Our first version scored 96.56% on a public dataset, but that test was too easy and the number didn't hold up in the real app, so we rebuilt the data and the test. The lower numbers are the honest ones.

## Limits (please read)

- The phishing scanner only reads the link. It doesn't open the page, and it misses some phishing links. "No signs of phishing" does not mean a link is safe.
- The file scanner only recognizes files that other antivirus engines have already seen. A brand new or changed file shows as "not recognized." Files over 25 MB are not accepted.
- The Wi-Fi check inside the app is basic. The deeper scan needs the computer scanner.
- The VPN feature we planned is not built.
- The password vault is a working prototype and hasn't been reviewed by an outside expert.
- This is a student project. It is a helpful second opinion, not a replacement for a full antivirus.

## Credits

Phishing data came from the PhiUSIIL dataset (UCI), the StealthPhisher 2025 dataset, the Tranco list of popular sites, and the OpenPhish feed. File lookups use the VirusTotal API. Password breach checks use the Have I Been Pwned Pwned Passwords service.
