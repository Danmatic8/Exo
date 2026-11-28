# Quiz « oral du jury » : 40 questions

Réponds **à voix haute ou par écrit, sans notes**, puis déplie la réponse. Note ton score dans le tableau en bas.
Une réponse ne compte que si tu as donné l'**intuition** ET le **mécanisme**.

## Crypto

<details><summary>1. Quelle est la différence entre encoder et chiffrer ?</summary>
Encoder change la représentation, sans secret (base64, hex). Chiffrer nécessite une clé : sans elle, impossible de revenir au clair.</details>

<details><summary>2. Pourquoi m^(ed) ≡ m mod n en RSA ?</summary>
ed = 1 + kφ(n) et, par Euler, m^φ ≡ 1, donc m^(ed) = m·(m^φ)^k ≡ m.</details>

<details><summary>3. Pourquoi e = 3 sans padding est-il dangereux ?</summary>
Si m³ < n, la réduction modulo n n'a pas lieu : c = m³ dans les entiers, et une racine cubique entière suffit.</details>

<details><summary>4. Expliquez l'attaque de Håstad.</summary>
Le même m est chiffré avec e = 3 sous 3 modules. Le CRT donne m³ mod n₁n₂n₃ ; comme m < nᵢ, m³ < n₁n₂n₃, donc c'est m³ exactement. On prend la racine cubique.</details>

<details><summary>5. Module commun : que faut-il et pourquoi ça marche ?</summary>
Même n, même m, e₁ et e₂ premiers entre eux. Bézout donne ue₁ + ve₂ = 1, donc c₁ᵘc₂ᵛ = m. Si u < 0, on inverse c₁ modulo n.</details>

<details><summary>6. Quel indice fait penser à Wiener ?</summary>
e très grand (de l'ordre de n), ce qui suggère un d petit. k/d est alors une réduite de la fraction continue de e/n.</details>

<details><summary>7. Pourquoi Fermat marche-t-il quand p et q sont proches ?</summary>
n = a² − b² avec a = (p+q)/2 ≈ √n et b = (q−p)/2 petit. En partant de ⌈√n⌉, on trouve a en peu d'itérations.</details>

<details><summary>8. Deux clés RSA différentes partagent un premier. Comment le trouver ?</summary>
pgcd(n₁, n₂) = p, instantané par l'algorithme d'Euclide.</details>

<details><summary>9. Qu'est-ce qui protège réellement RSA de ces attaques ?</summary>
Un padding aléatoire (OAEP pour le chiffrement, PSS pour la signature), des premiers aléatoires indépendants et des tailles correctes.</details>

<details><summary>10. Pourquoi ECB est-il faible même sans oracle ?</summary>
Des blocs clairs identiques donnent des blocs chiffrés identiques : la structure du message fuit (pingouin ECB) et les blocs peuvent être réordonnés.</details>

<details><summary>11. Décrivez l'ECB byte-at-a-time.</summary>
On aligne l'octet inconnu en dernière position d'un bloc avec du padding contrôlé, on mémorise le bloc chiffré, puis on essaie les 256 valeurs jusqu'à retrouver le même bloc. On décale et on répète.</details>

<details><summary>12. Formule de déchiffrement CBC ?</summary>
Pᵢ = D(Cᵢ) ⊕ Cᵢ₋₁ (avec C₀ = IV).</details>

<details><summary>13. Comment fonctionne le bit-flipping CBC ?</summary>
Modifier un octet de Cᵢ₋₁ modifie le même octet de Pᵢ par XOR (Pᵢ' = Pᵢ ⊕ Δ). Le bloc Pᵢ₋₁ est détruit. Cela marche car CBC n'apporte aucune intégrité.</details>

<details><summary>14. Qu'est-ce qu'un padding oracle et pourquoi n'a-t-on pas besoin de la clé ?</summary>
Le serveur révèle si le padding PKCS#7 est valide. On forge le bloc précédent pour obtenir 01, puis 02 02, etc., ce qui révèle D(C) octet par octet. P = D(C) ⊕ Cᵢ₋₁ : on n'a jamais besoin de la clé, seulement de l'oracle.</details>

<details><summary>15. Coût maximal d'un padding oracle ?</summary>
256 essais × 16 octets = 4 096 requêtes par bloc.</details>

<details><summary>16. Que se passe-t-il si un nonce CTR est réutilisé ?</summary>
Le keystream est le même, donc C₁ ⊕ C₂ = P₁ ⊕ P₂ (two-time pad). On attaque par crib dragging ; si on connaît P₁, on obtient P₂.</details>

<details><summary>17. Pourquoi sha1(secret‖msg) est-il vulnérable ?</summary>
Merkle-Damgård : le hash est l'état interne final. On reprend depuis cet état pour hacher msg‖padding‖ajout ; il suffit de connaître la longueur du secret.</details>

<details><summary>18. Quelle construction n'est pas vulnérable à la length extension ?</summary>
HMAC, SHA-3 (éponge), BLAKE2 en mode keyed.</details>

<details><summary>19. Formule d'une signature ECDSA et attaque par nonce réutilisé ?</summary>
s = k⁻¹(z + rd) mod n. Même k, donc même r. k = (z₁−z₂)/(s₁−s₂), puis d = (s·k − z)/r mod n.</details>

<details><summary>20. Contre-mesure au nonce réutilisé ?</summary>
Nonces déterministes RFC 6979 (k dérivé de d et du message par HMAC), ou Ed25519.</details>

<details><summary>21. Pourquoi un DH de 256 bits peut-il être cassé en quelques secondes ?</summary>
Si p − 1 est friable, Pohlig-Hellman découpe le log en petits logs (un par facteur premier) et les recolle par CRT. Coût ≈ Σ√qᵢ.</details>

<details><summary>22. Qu'est-ce qu'un safe prime et pourquoi l'utiliser ?</summary>
p = 2q + 1 avec q premier : le seul grand sous-groupe a un ordre premier q, donc Pohlig-Hellman n'apporte rien.</details>

<details><summary>23. Principe du BSGS ?</summary>
a = im + j avec m ≈ √N ; table des g^j (pas de bébé), puis on teste A·g^(−im) (pas de géant). Coût O(√N).</details>

<details><summary>24. Comment trouver la longueur d'une clé Vigenère ?</summary>
Kasiski (distances entre répétitions, multiples de L) et IC (proche de 0,066 ou 0,078 par colonne pour la bonne L).</details>

## Reverse

<details><summary>25. Dans quels registres passent les arguments sous Linux x86-64 ?</summary>
rdi, rsi, rdx, rcx, r8, r9, puis la pile. Retour dans rax.</details>

<details><summary>26. Que fait test eax, eax ; jz ?</summary>
Il calcule eax & eax et met ZF = 1 si eax vaut 0. jz saute alors si eax == 0.</details>

<details><summary>27. Que signifient les opcodes 74 et 75 ?</summary>
JZ/JE court et JNZ/JNE court. Échanger l'un pour l'autre inverse la condition.</details>

<details><summary>28. Qu'est-ce qu'un binaire strippé et comment s'orienter ?</summary>
La table des symboles est retirée, donc plus de noms de fonctions. On part des chaînes (« Correct ») et de leurs références, et des appels libc.</details>

<details><summary>29. Qu'est-ce que PIE et quel impact pour gdb et Ghidra ?</summary>
Le code est chargé à une adresse aléatoire. Les offsets restent identiques : réelle = base + (Ghidra − base_Ghidra).</details>

<details><summary>30. Pourquoi ltrace révèle-t-il parfois le flag ?</summary>
Il intercepte les appels de bibliothèque via la PLT. Si le binaire fait strcmp(input, flag), le second argument s'affiche en clair.</details>

<details><summary>31. Comment fonctionne l'anti-debug PTRACE_TRACEME ?</summary>
Un processus ne peut avoir qu'un traceur. Sous gdb, l'appel échoue (−1) et le programme détecte le débogueur.</details>

<details><summary>32. Trois façons de le contourner ?</summary>
Faux ptrace en LD_PRELOAD, patch du saut, gdb avec `catch syscall ptrace` puis $rax = 0.</details>

<details><summary>33. Quand un patch ne donne-t-il pas le flag ?</summary>
Quand le flag est calculé à partir de l'entrée (il faut alors la bonne entrée). Un patch suffit si le flag est indépendant de l'entrée.</details>

<details><summary>34. Qu'est-ce qu'un packer ?</summary>
Un programme qui compresse ou chiffre le code, avec un stub qui le restaure en mémoire au lancement. On le défait avec l'outil officiel ou par un dump mémoire après décompression.</details>

<details><summary>35. Pourquoi utiliser BitVec et non Int dans Z3 ?</summary>
BitVec reproduit l'arithmétique machine (débordement modulo 2ⁿ, signé ou non). Int est un entier mathématique : le modèle serait faux.</details>

<details><summary>36. Qu'est-ce que l'exécution symbolique et sa limite principale ?</summary>
On exécute avec des entrées symboliques en accumulant les conditions de chemin, puis on résout pour atteindre la cible. Limite : l'explosion du nombre de chemins.</details>

<details><summary>37. Pourquoi .NET se décompile-t-il si bien ?</summary>
Le CIL conserve des métadonnées complètes (classes, méthodes, types). Seul le JIT produit du code machine.</details>

<details><summary>38. Structure d'un APK ?</summary>
Un ZIP avec AndroidManifest.xml, classes.dex (Dalvik), res/, assets/, lib/*.so.</details>

<details><summary>39. Pourquoi un binaire Go strippé reste-t-il analysable ?</summary>
La pclntab (table adresses → noms) est nécessaire au runtime et reste présente. GoReSym ou Ghidra la relisent.</details>

<details><summary>40. Comment attaquer une VM maison ?</summary>
Trouver la boucle de dispatch, documenter les opcodes, écrire un désassembleur, lire le programme de la VM, puis l'inverser ou le résoudre symboliquement.</details>

## Suivi

| Date | Score crypto /24 | Score reverse /16 | Questions ratées → fiche à relire |
|---|---|---|---|
| | | | |
