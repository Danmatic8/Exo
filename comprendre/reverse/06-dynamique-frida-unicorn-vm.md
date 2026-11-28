# Fiche reverse 06 — Analyse dynamique avancée : Frida, Unicorn, VM maison

## Frida : instrumentation dynamique
- **Idée :** Frida injecte un moteur JavaScript dans le processus vivant. On peut **intercepter** une fonction (`Interceptor.attach`), lire ses arguments à l'entrée (`onEnter`) et son résultat à la sortie (`onLeave`), ou la remplacer.
- **Cas typique :** le flag est déchiffré en mémoire puis effacé. Un hook en `onLeave` de la fonction de déchiffrement le lit **au moment où il existe**.
- **Phrase jury :** « L'obfuscation rend l'analyse statique coûteuse, mais le programme doit bien manipuler le flag en clair à un moment : nous l'avons capturé à cet instant. »
- Android : les mêmes hooks sur les méthodes Java via `Java.use(...)`.

## Unicorn : émulation de CPU
- **Idée :** on exécute **seulement une fonction** du binaire dans un CPU émulé. Pas d'OS, donc pas d'anti-debug, et on contrôle toute la mémoire.
- **Usage :** appeler une fonction de dérivation de clé des milliers de fois pour un bruteforce, ou tracer chaque instruction d'un code obfusqué.
- **Limite :** les appels à la libc ou au noyau ne sont pas disponibles. Il faut les « hooker », c'est-à-dire les simuler.

## VM maison (bytecode personnalisé)
- **Idée :** l'auteur crée son propre jeu d'instructions. Le binaire contient un **interpréteur** : une boucle avec `switch(opcode)` (la *table de dispatch*) et un **bytecode** en données.
- **Méthode experte :**
  1. Identifier la boucle de dispatch, le compteur de programme, les registres ou la pile de la VM.
  2. Documenter chaque `case` : opcode, nombre d'opérandes, effet.
  3. Écrire un **désassembleur** (une ligne par opcode), puis lire le programme de la VM, qui est souvent court.
  4. Inverser ce programme, ou l'émuler **symboliquement** avec Z3.
- **Phrase jury :** « Plutôt que d'analyser les milliers d'instructions x86 de l'interpréteur, nous avons remonté le niveau d'abstraction : un désassembleur pour la VM, puis l'analyse de son programme. »

## Auto-test
1. Quelle différence entre Frida (instrumentation) et Unicorn (émulation) ?
2. Pourquoi est-il rentable d'écrire un désassembleur pour une VM ?
3. Que faire si la fonction émulée par Unicorn appelle `malloc` ?
