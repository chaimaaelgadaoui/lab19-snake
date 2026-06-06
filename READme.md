# LAB 19 — Snake : PwnSec CTF 2024 (Mobile Hard)

**Cours :** Sécurité des applications mobiles  
**Étudiante :** Chaimaa ELGADAOUI  
**Objectif :** Extraire le flag caché dans une application Android protégée par des mécanismes anti-root, anti-émulateur et anti-Frida, via une exploitation de la désérialisation SnakeYAML (CVE-2022-1471).

--- 
## 1. Environnement de travail

J'ai commencé par vérifier que tous les outils nécessaires étaient installés et fonctionnels sur ma machine Windows 10.

```powershell
jadx --version
apktool --version
adb version
java -version
adb devices
```

![Vérification des outils](images/SS-01.png)

| Outil | Version | Statut |
|-------|---------|--------|
| jadx | 1.5.0 | ✅ Installé |
| apktool | 2.9.3 | ✅ Installé |
| adb | 1.0.41 (37.0.0) | ✅ Installé |
| Java | 25.0.2 LTS | ✅ Installé |
| Émulateur | emulator-5554 | ✅ Connecté |
| OS | Windows 10.0.26200 | ✅ |

L'émulateur Android (API 28) était actif et reconnu par `adb devices` sous l'identifiant `emulator-5554`.

J'ai ensuite organisé mon espace de travail dans `C:\Users\USER\Desktop\lab19-snake\` et installé l'APK original :

```bash
adb install snake.apk
```

![Structure du dossier de travail](images/SS-02.png)

| Fichier | Taille | Description |
|---------|--------|-------------|
| `snake.apk` | 5 757 639 o | APK original du challenge |
| `snake_smali/` | — | Décompilation apktool |
| `snake_patched.apk` | 5 871 647 o | APK patché et recompilé |
| `snake_patched.apk.idsig` | 54 771 o | Fichier de signature |
| `Skull_Face.yml` | 104 o | Payload YAML |
| `test.jks` | 2 692 o | Keystore de signature |
| `images/` | — | Screenshots du lab |

---

## 2. Analyse statique avec Jadx-GUI

J'ai ouvert `snake.apk` dans Jadx-GUI pour analyser le code source décompilé.

### 2.1 — MainActivity : structure générale

![MainActivity - imports et structure](images/SS-03.png)

Le package principal est `com.pwnsec.snake`. Dès le bloc `static`, j'observe que la librairie native est chargée via `System.loadLibrary("snake")`. Les imports révèlent l'utilisation de `android.os.Build`, `android.util.Log`, et plusieurs classes `java.io.*` pour la lecture de fichiers.

### 2.2 — Protections dans onCreate()

![onCreate - détection root et permissions](images/SS-04.png)

Dans la méthode `onCreate()`, j'ai identifié les protections suivantes :

- **Détection root** : appel à `isDeviceRooted(getApplicationContext())`. Si la détection retourne `true`, l'application log `"Root detected! Exiting application."` puis appelle `finish()` et `System.exit(0)`, ce qui ferme immédiatement l'app.
- **Vérification des permissions** : contrôle de `READ_EXTERNAL_STORAGE` selon le SDK_INT. Sur API ≥ 33, la logique de permissions diffère.

### 2.3 — Logique du challenge dans la méthode E()

![Méthode E() - lecture du fichier YAML](images/SS-05.png)

J'ai trouvé la méthode clé `E()` qui contient toute la logique du challenge :

```java
String stringExtra = intent.getStringExtra("SNAKE");
if (intent.hasExtra("SNAKE") && stringExtra.equals("BigBoss")) {
    File file = new File(Environment.getExternalStorageDirectory(), "snake", "Skull_Face.yml");
    // parsing SnakeYAML...
    Object f2 = eVar.f(fileInputStream); // désérialisation unsafe
    Log.d("Skull Face data: ", f2.toString());
}
```

Deux conditions doivent être satisfaites :
1. L'Intent doit contenir l'extra `SNAKE` avec la valeur exacte `BigBoss`
2. Le fichier `/sdcard/snake/Skull_Face.yml` doit exister

### 2.4 — Classe BigBoss : la cible de l'exploitation

![Classe BigBoss](images/SS-06.png)

La classe `com.pwnsec.snake.BigBoss` est la cible de l'exploitation :

```java
public BigBoss(String str) {
    String stringFromJNI = stringFromJNI(str);
    if (str.equals("Snaaaaaaaaaaaaaake")) {
        Log.d("BigBoss: ", hexToAscii(stringFromJNI));
    }
}
public native String stringFromJNI(String str);
```

- Le constructeur reçoit une chaîne et la passe à la fonction native `stringFromJNI()`
- Si la chaîne est exactement `"Snaaaaaaaaaaaaaake"`, le résultat est converti de hex vers ASCII via `hexToAscii()` et loggé
- La méthode `hexToAscii()` parcourt la string deux caractères par deux et les convertit en caractères ASCII
- `stringFromJNI` est native → la logique de génération du flag est dans la `.so`

---

## 3. Patch Smali — Bypass des protections

Puisque les protections anti-root bloquent l'exécution normale, j'ai utilisé apktool pour décompiler l'APK en Smali et patcher les méthodes de détection.

### 3.1 — Décompilation

```bash
apktool d snake.apk -o snake_smali
```

### 3.2 — Identification des méthodes de détection

J'ai recherché les patterns liés aux protections dans le fichier Smali :

```powershell
Select-String -Path snake_smali\smali\com\pwnsec\snake\MainActivity.smali `
  -Pattern "isDeviceRooted|isEmulator|frida"
```

![Recherche des méthodes de détection](images/SS-07.png)

Résultats trouvés :
- `isDeviceRooted` déclarée à la **ligne 368**
- Appelée dans `onCreate` à la **ligne 570**

Une recherche étendue a aussi révélé de nombreuses chaînes liées aux binaires `su` (lignes 46–60), aux apps de root management (`com.noshufou.android.su`, `eu.chainfire.supersu`, etc.) et à la méthode `checkForRootShell()`.

### 3.3 — Patch de isDeviceRooted()

J'ai ouvert le fichier `MainActivity.smali` et remplacé l'intégralité du corps de la méthode `isDeviceRooted` par un retour forcé à `false` :

![Patch Smali - isDeviceRooted](images/SS-08.png)

```smali
.method public static isDeviceRooted(Landroid/content/Context;)Z
    .locals 1
    const/4 v0, 0x0
    return v0
.end method
```

En forçant `const/4 v0, 0x0` (false) et en retournant immédiatement, toute la logique de détection est court-circuitée.

### 3.4 — Recompilation et signature

```bash
# Recompilation
apktool b snake_smali -o snake_patched.apk

# Signature avec le keystore généré
apksigner sign --ks test.jks snake_patched.apk

# Installation de la version patchée
adb install -r snake_patched.apk
```

---

## 4. Création du payload YAML
 
J'ai créé le dossier cible sur le stockage externe de l'émulateur :
 
```bash
adb shell mkdir -p /sdcard/snake
```
 
J'ai créé le fichier `Skull_Face.yml` avec le payload d'exploitation SnakeYAML :
 
```yaml
!!com.pwnsec.snake.BigBoss ["Snaaaaaaaaaaaaaake"]
```
 
**Explication du payload :**
- `!!com.pwnsec.snake.BigBoss` : tag YAML global qui force SnakeYAML à instancier directement la classe Java `BigBoss` (comportement unsafe — CVE-2022-1471 sur SnakeYAML < 2.0)
- `["Snaaaaaaaaaaaaaake"]` : argument passé au constructeur, correspond exactement à la chaîne attendue par `BigBoss`
- Lors de la désérialisation, SnakeYAML instancie `BigBoss("Snaaaaaaaaaaaaaake")`, ce qui déclenche l'appel à `stringFromJNI()` puis le log du flag
Transfert du fichier sur l'émulateur et vérification :
 
```bash
adb push Skull_Face.yml /sdcard/snake/Skull_Face.yml
adb shell ls /sdcard/snake/
```
 
![Création et push du payload YAML](images/SS-09.png)
 
Le fichier de 104 bytes a été transféré avec succès. La commande `adb shell ls` confirme la présence de `Skull_Face.yml` dans `/sdcard/snake/`.
 
---

## 5. Lancement avec l'Intent approprié

J'ai lancé `MainActivity` en passant l'extra Intent requis :

```bash
adb shell am start -n com.pwnsec.snake/.MainActivity -e SNAKE BigBoss
```

**Décomposition de la commande :**

| Paramètre | Valeur | Rôle |
|-----------|--------|------|
| `-n` | `com.pwnsec.snake/.MainActivity` | Composant cible |
| `-e SNAKE` | `BigBoss` | Extra Intent requis par la condition |

Cette commande satisfait la vérification `intent.hasExtra("SNAKE") && stringExtra.equals("BigBoss")` dans `MainActivity.E()`, ce qui déclenche la lecture de `Skull_Face.yml` et sa désérialisation.

---

## 6. Récupération du flag via logcat

Le flag n'est pas affiché à l'écran mais dans les logs système. J'ai filtré avec :

```bash
adb logcat | grep -i "PWNSEC"
# ou
adb logcat | grep -i "BigBoss"
```

**Flag obtenu :**

```
PWNSEC{W3'r3_N0t_T00l5_0f_The_g0v3rnm3n7_0R_4ny0n3_3ls3}
```

---



---

