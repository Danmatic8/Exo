# Fiche reverse 05 — Formats : .pyc, .NET, APK, Go

## Point commun à expliquer au jury
Plus un format conserve de **métadonnées** (noms, types), plus la décompilation est fidèle.
C, C++ et Rust compilés perdent presque tout. .NET, Java/Dalvik et Python gardent presque tout. Go est entre les deux, mais garde une table de fonctions.

## Python .pyc
- Python compile le code source en **bytecode** pour une machine virtuelle à pile. Le `.pyc` contient un en-tête de 16 octets (depuis 3.7 : magic, flags, date ou hash, taille), puis un objet code sérialisé avec `marshal`.
- Le **magic** identifie la version exacte. Le bytecode change à chaque version mineure, d'où les outils différents : uncompyle6/decompyle3 jusqu'à 3.8, pycdc au-delà.
- Le module `dis` désassemble toujours, à condition d'utiliser **la même version** de Python.
- PyInstaller : l'exécutable est une archive avec Python embarqué. On extrait les fichiers (pyinstxtractor), puis on décompile.

## .NET (C#, VB.NET)
- Compilé en **CIL** (bytecode) avec des **métadonnées** complètes : classes, méthodes, types. Le JIT le compile au lancement.
- dnSpy ou ILSpy reconstruisent un C# quasi identique à l'original. dnSpy permet aussi de **déboguer et modifier** une méthode.
- Obfuscation (ConfuserEx…) : renommages, chaînes chiffrées. `de4dot` défait les obfuscateurs connus.

## APK Android
- Un APK est une **archive ZIP** : `AndroidManifest.xml` (activités, permissions), `classes.dex` (bytecode **Dalvik**), `res/`, `assets/`, `lib/` (code natif `.so`).
- jadx décompile le Dalvik en Java ; apktool donne le **smali** (assembleur Dalvik) et permet de recompiler.
- Méthode : le manifeste donne l'activité principale, on suit le bouton « vérifier », jusqu'à la clé ou au tableau d'octets. Si la logique est dans un `.so`, on passe à Ghidra.

## Go
- Les binaires Go sont gros et statiques. Même strippés, ils gardent la **pclntab** : la table qui associe adresses et noms de fonctions, nécessaire au runtime (traces de panic, ramasse-miettes).
- GoReSym (Mandiant), ou Ghidra 11 et plus, relisent cette table et **renomment** des milliers de fonctions, dont `main.main`.
- Les chaînes Go ne sont pas terminées par `\0` : ce sont des couples (pointeur, longueur), donc `strings` les affiche « collées ».

## Auto-test
1. Pourquoi un .exe .NET se décompile-t-il mieux qu'un .exe en C ?
2. Pourquoi faut-il la bonne version de Python pour désassembler un .pyc ?
3. Que contient la pclntab et pourquoi n'est-elle pas supprimée par strip ?
