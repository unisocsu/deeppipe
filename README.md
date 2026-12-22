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

`DeepPipe-v1.0.1.apk` (ב-Releases; debug-signed):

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
אותו קוד, ארכיטקטורה אחרת. `runas-su` / ה-APK טרם נבדקו על אנדרואיד (נדרש מכשיר/VM עם
קרנל 5.8–5.16 לא מתוקן + SELinux permissive).

## HASHS (אמת לפני הרצה!)

```
DeepPipe-v1.0.1.apk
  C03D9D8C2B96E49AFFF683B07B92AB1A2460771C8B68A8EE38D65BC8B7821AF5
runas-su-aarch64-static
  A6FEC5B882A436605714B91EBB6012993F3CB33FA40A70F21A7BA069381CEDE6
runas-su-x86_64-static
  CB02B73E8AC298AFFAC0AFC050A0D7B48258B0CE9D859F715E16841E0357F9D5
ssrv-aarch64-static
  2A8088C2E33DC10E93739ED82E4DCD2FE582C7A6A7037BBED3281CB68E577B97
ssrv-x86_64-static
  0645515B85504DF130E483D2599E2B5746B28B47A1479C301385E6EC2FC49523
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
