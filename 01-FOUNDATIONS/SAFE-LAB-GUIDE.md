# Safe Lab Practice — Before You Run Anything

1. Use a dedicated virtual machine or isolated lab network where possible.
2. Take a VM snapshot before testing so you can restore the lab.
3. Use generated/sample logs or systems you own or have explicit permission to test.
4. Do not execute live malware on your daily-use computer or a corporate network.
5. Do not use real employee credentials, production tokens, private emails, or confidential URLs in public datasets or third-party scanning services.
6. Keep API keys in environment variables or a secret store. Never commit them to GitHub.
7. When a playbook recommends containment, blocking, or account changes, practise the decision in a simulated environment unless you have explicit approval in a real environment.
8. Save only sanitized screenshots and sample records. Remove usernames, email addresses, internal IPs if sensitive, tenant IDs, tokens, and other identifying information before publishing.

A lab is successful when you can explain the evidence and limitations, not when you generate the largest number of alerts.
