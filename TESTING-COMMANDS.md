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

---

## After any scan

```powershell
dexter view <run-id>
```
(`<run-id>` is printed at the end of every scan, e.g. `run-20261204-204040`.)
