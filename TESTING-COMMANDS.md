# Dexter — Ready-to-run Test Commands

Copy-paste directly in PowerShell (venv activated, inside `F:\Dexter-CLI`).

## CLI mode (`dexter --target ...`)

### Kartik's own live websites

```powershell
dexter authorize https://www.cardio-xai.tech/
dexter --target https://www.cardio-xai.tech/
```

```powershell
dexter authorize https://www.zkredit.tech/
dexter --target https://www.zkredit.tech/
```

```powershell
dexter authorize https://z-kredit-one.vercel.app/
dexter --target https://z-kredit-one.vercel.app/
```

### Websites given by Vikrant

```powershell
dexter authorize https://www.vikrantkadam.me/
dexter --target https://www.vikrantkadam.me/
```

### Local codebases (SAST)

```powershell
dexter --target .\buyhatke
```

```powershell
dexter --target ..\securitydemo
```

### Dummy demo sites (per-site SAST)

```powershell
dexter --target ..\securitydemo\greenfield-ecommerce
dexter --target ..\securitydemo\healthbridge-clinic
dexter --target ..\securitydemo\inkwell-blog
dexter --target ..\securitydemo\meridian-bank
dexter --target ..\securitydemo\nimbus-saas
```

### Dummy demo sites — run it live, then DAST-scan

Each has its own run script. Open one in its own PowerShell tab, then open the URL in a browser to see it:

| Site                 | Run                                                          | URL                    |
|----------------------|---------------------------------------------------------------|-------------------------|
| buyhatke             | `.\buyhatke\run_buyhatke.ps1`                                 | http://localhost:5000  |
| greenfield-ecommerce | `..\securitydemo\greenfield-ecommerce\run_greenfield.ps1`    | http://localhost:5001  |
| meridian-bank        | `..\securitydemo\meridian-bank\run_meridian.ps1`             | http://127.0.0.1:5002  |
| healthbridge-clinic  | `..\securitydemo\healthbridge-clinic\run_healthbridge.ps1`   | http://127.0.0.1:5003  |
| nimbus-saas          | `..\securitydemo\nimbus-saas\run_nimbus.ps1`                 | http://localhost:4000  |
| inkwell-blog         | `..\securitydemo\inkwell-blog\run_inkwell.ps1`               | http://localhost:4100  |

Once a site is running, DAST-scan it live:

```powershell
dexter authorize http://localhost:5000
dexter --target http://localhost:5000
```

```powershell
dexter authorize http://localhost:5001
dexter --target http://localhost:5001
```

```powershell
dexter authorize http://127.0.0.1:5002
dexter --target http://127.0.0.1:5002
```

```powershell
dexter authorize http://127.0.0.1:5003
dexter --target http://127.0.0.1:5003
```

```powershell
dexter authorize http://localhost:4000
dexter --target http://localhost:4000
```

```powershell
dexter authorize http://localhost:4100
dexter --target http://localhost:4100
```

---

## wakeupdexter mode (interactive command center)

Launch once:
```powershell
wakeupdexter
```

**Inside wakeupdexter, do NOT type `dexter` or `--target` — just the bare command.**
Right: `scan .\buyhatke`   Wrong: `dexter --target .\buyhatke` or `scan --target .\buyhatke`

Then type these inside it (one pair at a time):

```
authorize https://www.cardio-xai.tech/
scan https://www.cardio-xai.tech/
```

```
authorize https://www.zkredit.tech/
scan https://www.zkredit.tech/
```

```
authorize https://z-kredit-one.vercel.app/
scan https://z-kredit-one.vercel.app/
```

```
authorize https://www.vikrantkadam.me/
scan https://www.vikrantkadam.me/
```

```
scan .\buyhatke
```

```
scan ..\securitydemo
```

```
scan ..\securitydemo\greenfield-ecommerce
scan ..\securitydemo\healthbridge-clinic
scan ..\securitydemo\inkwell-blog
scan ..\securitydemo\meridian-bank
scan ..\securitydemo\nimbus-saas
```

Dummy sites, once running live (see the table above for run scripts + URLs):

```
authorize http://localhost:5000
scan http://localhost:5000
```

```
authorize http://localhost:5001
scan http://localhost:5001
```

```
authorize http://127.0.0.1:5002
scan http://127.0.0.1:5002
```

```
authorize http://127.0.0.1:5003
scan http://127.0.0.1:5003
```

```
authorize http://localhost:4000
scan http://localhost:4000
```

```
authorize http://localhost:4100
scan http://localhost:4100
```

---

## After any scan

```powershell
dexter view <run-id>
```
(`<run-id>` is printed at the end of every scan, e.g. `run-20261204-204040`.)

















dexter --target .\buyhatke
dexter --target ..\securitydemo\greenfield-ecommerce
dexter --target ..\securitydemo\healthbridge-clinic
dexter --target ..\securitydemo\inkwell-blog
dexter --target ..\securitydemo\meridian-bank
dexter --target ..\securitydemo\nimbus-saas



Site	Run (from F:\Dexter-CLI)	URL
greenfield-ecommerce	..\securitydemo\greenfield-ecommerce\run_greenfield.ps1	http://localhost:5001
meridian-bank	..\securitydemo\meridian-bank\run_meridian.ps1	http://127.0.0.1:5002
healthbridge-clinic	..\securitydemo\healthbridge-clinic\run_healthbridge.ps1	http://127.0.0.1:5003
nimbus-saas	..\securitydemo\nimbus-saas\run_nimbus.ps1	http://localhost:4000
inkwell-blog	..\securitydemo\inkwell-blog\run_inkwell.ps1	http://localhost:4100



