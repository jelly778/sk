# Subdomain Finder Pro — Windows 10 64-bit

Professional GUI build package. The final `SubdomainFinderPro.exe` is intended to run on Windows 10 64-bit without Python installed.

## Option 1 — Build on a Windows PC
1. Install Python 3.11+ only on the computer used to build the EXE: https://www.python.org/downloads/windows/
2. During setup, enable **Add Python to PATH**.
3. Extract this ZIP.
4. Double-click `Build_EXE_Windows.bat`.
5. When it finishes, find `dist\SubdomainFinderPro.exe`.

Python is needed only to build the EXE, not to run the resulting EXE.

## Option 2 — Build using GitHub Actions (no local Python)
1. Create a GitHub repository and upload the contents of this ZIP.
2. Open the repository's **Actions** tab.
3. Select **Build Windows EXE** and click **Run workflow**.
4. When the workflow finishes, open the run and download the artifact named `SubdomainFinderPro-Windows10-x64`.
5. Extract it to get `SubdomainFinderPro.exe`.

This method builds on a Windows runner in GitHub Actions.

## Use
- Enter a domain you own or are authorized to test.
- Click **Find & Verify**.
- Use the 404 filter if needed.
- Export results as CSV or TXT.

## Notes
- Subdomain discovery depends on public certificate/DNS data and is not exhaustive.
- HTTP checks are basic reachability checks. Some hosts may block automated requests or return different responses depending on path, headers, or network.
- The app makes requests to public sources (crt.sh and HackerTarget) and discovered in-scope hostnames.
- Use only on domains you own or have written permission to assess.
