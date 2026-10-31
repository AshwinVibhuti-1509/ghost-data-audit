# Publish this repository

Suggested repository name: `ghost-data-audit`

Suggested description: `Evidence-based deletion auditing in Python. Identity resolution, temporal safeguards, policy-aware remediation, 123 tests and a runnable synthetic demo.`

Suggested topics: `python`, `data-privacy`, `data-engineering`, `audit`, `hackathon`, `testing`, `identity-resolution`.

## Upload from your computer

1. Extract the ZIP. Open the `orchestrate_github` folder.
2. Sign into your own GitHub account and create a repository named `ghost-data-audit`. Choose Public if you want it on your portfolio. Leave the automatic README, license and .gitignore options unchecked because this package already contains the required files.
3. Open a terminal in the extracted folder and run the commands below. Replace YOUR_USERNAME with your GitHub username.

```bash
git init
git branch -M main
git add .
git status
git commit -m "Publish ORCHESTRATE deletion audit and synthetic demo"
git remote add origin https://github.com/YOUR_USERNAME/ghost-data-audit.git
git push -u origin main
```

4. Open the repository's Actions tab and check the Tests and synthetic demo workflow.
5. Add the description and topics using the About section's settings.
6. Pin the repository to your profile if you want it visible to reviewers.

Upload the extracted files rather than the ZIP itself. Git preserves the workflow under `.github/` and the `.gitignore` file. The ignored competition dataset, private logs and original output should stay on your computer.

A license is a separate publication decision. The package currently grants no open-source license. Choose one only for material you have authority to license.
