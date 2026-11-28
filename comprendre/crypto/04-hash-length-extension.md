# Fiche crypto 04 — Hash length extension

## Idée en une phrase
Avec MD5, SHA-1 et SHA-256, **le hash final est l'état interne** de la fonction. On peut donc reprendre le calcul là où il s'est arrêté
et ajouter des données, sans connaître le secret placé au début.

## Mécanique : la construction de Merkle-Damgård
1. Message + padding : `0x80`, puis des `0x00`, puis la **longueur en bits** sur 8 octets (big-endian pour SHA, little-endian pour MD5). Le tout est un multiple de 64 octets.
2. État initial fixe IV, puis pour chaque bloc : état = compression(état, bloc).
3. Hash = état final.

Le serveur calcule H(secret ‖ msg). On connaît ce hash, msg et (à deviner) len(secret).
- On recalcule le padding P qu'avait secret ‖ msg (il ne dépend que de la **longueur**).
- On initialise l'état avec le hash connu et on compresse `ajout` (avec un nouveau padding correspondant à la longueur totale).
- On obtient H(secret ‖ msg ‖ P ‖ ajout) **sans connaître le secret**. On envoie msg ‖ P ‖ ajout avec ce nouveau hash.

## Reconnaître
- Du code `sha1(SECRET + data)` ou `md5(key + msg)` utilisé comme signature ou MAC.
- On reçoit un couple (données, signature) et on veut ajouter `&admin=1`.
- La longueur du secret est inconnue : on la **bruteforce contre le serveur** (pas en soumettant des flags !).

## Pourquoi le parseur accepte le message ?
Le message forgé contient des octets bizarres (`\x80\x00…`) au milieu. Le parseur de type `a=1&b=2` les ignore souvent et
lit le **dernier** `admin=1`. Mentionne-le : c'est un détail qui montre que tu as compris le scénario complet.

## Non vulnérables (à citer en contre-mesure)
**HMAC** (H(k ⊕ opad ‖ H(k ⊕ ipad ‖ m))), SHA-3/Keccak (construction éponge), BLAKE2/3 en mode keyed, SHA-512/256 tronqué.

## Auto-test
1. Pourquoi la longueur du secret est-elle nécessaire, mais pas sa valeur ?
2. Pourquoi H(msg ‖ secret) n'est-il pas vulnérable de la même façon ?
3. Pourquoi HMAC résiste-t-il ?
