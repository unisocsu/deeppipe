# DeepPipe — Dirty Pipe (CVE-2022-0847) selfbuilt

> **שם הקוד: DeepPipe** — מחווה ל-**DeepSeek V4.1 Flash**, ה-LLM שעבד על הפיתוח:
> לקח את הסקריפט הראשוני של Dirty Pipe — שמוכיח את הבאג במערכת ההפעלה — והפך אותו
> לכלי שימושי שמעניק **su לכל אפליקציה** במכשיר. שם חלופי שהוצע (ונפסל): **SU-pernova**.

⚠️ **WARNING / אזהרה — קרא לפני שאתה מריץ.**
Research/educational PoCs for a **patched** kernel bug. They work ONLY on:
1) unpatched Linux kernels **5.8 – 5.16** (fixed since 5.16.11 / 5.15.25 / 5.10.102 and Android SPL April 2022), and
2) `runas-su`/APK additionally require a device that ships with **SELinux disabled/permissive** (budget Chinese devices, head units, TV boxes).
On anything else they do nothing. **Use only on devices you own.** Not related to FRP / account locks / bootloader unlocking.

## מה יש כאן

| תיקייה / קובץ | מה זה |
|---|---|
| `src/`... (`runas-su/`, `dirtypipez.c`) | מקור C: `runas-su/` (stub + daemon + hijacker — שלנו), `dirtypipez.c` (blasty/EagleTube) |
| `app/` | פרויקט **Android APK** — כפתור אחד: "הקנה SU לכל אפליקציות" (למכשירי SELinux-off) |
| `build_runasu.py` | בניית הבינארים עם zig כצולב (וגם librunas.so ל-APK) |
| `LICENSE` | GPL-2.0 (פרימיטיב Dirty Pipe: Kellermann; SUID-hijack: blasty) |

בינארים: ב-**Releases** בלבד (לא ב-git). תיעוד מלא ומנוע התאמה: ראה
[המאגר הראשי](https://github.com/unisocsu/nobootloader-root-toolkit) → `docs/dirty-pipe.md`.

## ה-APK — כפתור אחד: "הקנה SU לכל האפליקציות"

`DeepPipe-v1.0.2.apk` (ב-Releases; debug-signed):

1. **בדיקת התאמה** — קרנל (`os.version`) + SELinux (`/sys/fs/selinux/enforce` / `getenforce`).
2. **הקנה SU לכל האפליקציות** — מריץ את `librunas.so` (ELF סטטי שנארז כ-jniLib ומחולץ ל-`nativeLibraryDir`):
   Dirty Pipe → מזריק stub ל-`/system/bin/run-as` → מריץ אותו (euid 0 כי SELinux כבוי) →
   `execve` ל-daemon (נכתב ל-`filesDir/ssrv`) → מאזין על `127.0.0.1:5557` → משחזר את run-as.
3. **בדיקת חיבור (id)** — מתחבר ל-`127.0.0.1:5557` ומציג את פלט `id`/`getenforce`.

**למה זה עובד (ולמה לא):** אנדרואיד **לא** מציבה `PR_SET_NO_NEW_PRIVS` לתהליכי אפליקציה
(ראה הערה ב-AOSP `com_android_internal_os_Zygote.cpp`: "breaks SELinux domain transition"),
ולכן exec של run-as מתוך אפליקציה **כן** יורש euid 0 — אבל רק כש-SELinux לא אוכף.
על enforcing: ה-domain של run-as/`setenforce` חסום, וה-APK יציג "לא יעבוד".
קרנל חייב להיות **5.8–5.16 לא מתוקן** (Dirty Pipe; תוקן 2022).

**אזהרה:** ברגע שה-daemon פועל, **כל אפליקציה** שמתחברת ל-`127.0.0.1:5557` מקבלת root shell.
זה פתח פתוח בכוונה (זה כל הרעיון) — נקה אחרי הבדיקה: `killall ssrv` או reboot.

**ארכיטקטורות:** arm64-v8a (מכשירים אמיתיים) + x86_64 (Android-x86 / Bliss ב-VM — לבדיקות).
ה-APK נבנה debug (חתימת debug; לא release keystore).

## אימות (Verification)

הבינארי `dirtypipe-fullroot-x86_64-static` **נבדק בהצלחה** ב-VM:

| | |
|---|---|
| סביבה | QEMU 11.2 (TCG), Alpine Linux 3.14.0 virt, קרנל **`5.10.43-0-virt`** (לא מתוקן) |
| הרצה ראשית | `/bin/bbsuid` (SUID) → 4 שורות ההדפסה → shell עם `uid=0(root)`; hash ה-SUID לפני/אחרי זהה |
| בדיקת הסלמה | הורצה מ-`uid=65534(nobody)` → ה-shell יצא `uid=0(root)` (הסלמה אמיתית); hash ה-SUID שוחזר |
| ניקוי | `/tmp/sh` הוסר |

הבינארי `dirtypipe-fullroot-aarch64-static` (עם payload arm64 שלנו) **טרם נבדק על חומרה** —
אותו קוד, ארכיטקטורה אחרת. ה-APK טרם נבדק על אנדרואיד (נדרש מכשיר/VM עם קרנל 5.8–5.16
לא מתוקן + SELinux permissive).

### בדיקת `runas-su` (Phase 2) — מה נמצא ותוקן ב-v1.0.2

בדיקה קפדנית של השרשרת על Alpine 3.14 (`5.10.43-0-virt`) כ-`nobody` מול `/tmp/suidtest` (SUID)
הראתה שהמנגנון עובד (stub מוזרק, run-as רץ euid 0, `ssrv` מאזין `127.0.0.1:5557` עם
`Uid: 65534 0 0 0`, ה-SUID שוחזר זהה), **אבל הלקוח קיבל `nobody`**:

- **באג 1 (אמיתי, תוקן):** `ssrv` לא איפס את ה-uid האמיתי. ה-real uid נשאר של הקורא (אפליקציה/`nobody`)
  בעוד euid=0, ולכן shell-ים (mksh/BusyBox sh) ומעט applets מזהים `ruid != euid` ומורידים הרשאות.
  התיקון: `setgroups(0,NULL); setgid(0); setuid(0)` בתחילת `ssrv` → `ruid=euid=suid=0` לכל הילדים.
- **באג 2 (תוקן):** `runas-su --client` לא יצא כשה-stdin נסגר ב-pipe (רק `POLLIN`, בלי `POLLHUP`).
  התיקון: `shutdown(fd, SHUT_WR)` ב-EOF של stdin והמשך קריאת פלט עד סגירת החיבור.

**v1.0.2 טרם נבדק** — בדיקת האימות החוזרת (אותה סביבה, strict) ממתינה להרצה.

## HASHS (אמת לפני הרצה!)

```
DeepPipe-v1.0.2.apk
  96928707312DE440DE99EB3554066CF95F18F818D85B3258280C63AD1BA1F797
runas-su-aarch64-static
  BA579F054F80B5F61FE4923BBD1DF65AA58B0BAA0E59A7D7B02CEC75519F0401
runas-su-x86_64-static
  C5F3110D4CDA39D57700F65629536444E364E39D2CB530BC314AD6752130BB22
ssrv-aarch64-static
  BB58ECF98264E5CEAD84DD12DE5D8DA7B84CF1228917A5761D55E5B320D5D3AF
ssrv-x86_64-static
  766C1CAEAF4E593D028FD20EEBF1F04C4C0444A4F5C67840A9D7A131F9035CB7
dirtypipe-fullroot-aarch64-static
  C18D1DC160A4D9576E3C268C4AA9446140D7509CAF6A2EB16F806E75ABFD4F41
dirtypipe-fullroot-x86_64-static
  1AB32882032389B9DAECF9A9A6132773ED2DF146B9F6A1C78D3C7ADE040F378D
```

## שימוש

```bash
# לינוקס — root מלא (דורש בינאירי setuid, קרנל 5.8–5.16 לא מתוקן):
./dirtypipe-fullroot-x86_64-static /usr/bin/mount      # או -aarch64-
rm -f /tmp/sh

# אנדרואיד עם SELinux כבוי/permissive — su לכל אפליקציה:
adb push runas-su-aarch64-static /data/local/tmp/
adb shell chmod 755 /data/local/tmp/runas-su-aarch64-static
adb shell /data/local/tmp/runas-su-aarch64-static /system/bin/run-as 5557
adb shell /data/local/tmp/runas-su-aarch64-static --client 5557   # root shell
```

או פשוט: **התקן את ה-APK** (עמוד Releases) → כפתור אחד → כל אפליקציה מתחברת ל-`127.0.0.1:5557`.

## מגבלות (אל תדלג)

- **לא על SELinux enforcing** — domain `runas` חסום ל-`setenforce`; אין R/W קרנל מ-Dirty Pipe.
- **לא על קרנל < 5.8** או מתוקן.
- **זמני** — אחרי reboot הכול נעלם.
- `127.0.0.1:5557` = root shell לכל מי שמתחבר — נקה אחרי בדיקה (`killall ssrv` / reboot).
