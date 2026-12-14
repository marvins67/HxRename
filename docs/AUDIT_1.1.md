# HxRenameLT 1.1 — Audit du firmware Helix LT 3.80.0

## Périmètre et état

Analyse statique de l'original Helix_LT_v3.80.0_0x7d01f5efb.hxf fourni par l'utilisateur.
MD5 officiel : 7505704bd858864e38147e776b3cb7b2.
MD5 L6IA : f449ef308e61ee82ef48cf63d4052d7b.
Aucun firmware, ni extrait binaire, n'est distribué dans le dépôt. Les résultats matériels du canary sont consignés en fin de document.
Les informations propres au HX Stomp ne doivent pas être transposées au LT sans vérification.

## Structure et tables

- FORM/L6FF, HEAD, un dinf, data zlib sans octet de padding final.
- L6IA : 0x56182e8 octets, 16 entrées. Entry 0 et Entry 1 identiques à l'origine (application de taille 0x178008) ; seule la 0 est modifiée. Entry 2 : DSP ; 3 : image 4321 ; 4 : descripteurs de modèles ; 5 : graphes.
- Segments de l'application décodée : adresses 0x10000000, 0x10088a10, 0x28000000, 0x20000000.
- Table 1 : adresse 0x2813bba4, offset fichier 0x14feac, 823 lignes de 12 octets, cinq pointeurs contrôlés. Identifiants uniques exactement égaux à ceux de la Table 2.
- Table 2 : pointeur 0x280e0824, offset 0xf4b30, 823 lignes de 44 octets ; nom court à +4 (16 octets).
- Menus : pointeurs 0x2813abb8, compteurs 0x2813ace8 ; 76 slots de listes, 1056 lignes de 48 octets ; nom à +14 (26 octets, NUL inclus). 793 identifiants distincts.
- Les limites de stockage ne garantissent pas la largeur visuelle affichable.

## Microphones : confirmation par désassemblage Thumb-2

Observations sur l'Entry 0 décodée de l'original, segment à 0x28000000, avec llvm-objdump (Cortex-M4). Les adresses suivantes sont des adresses virtuelles ; les offsets de fichier sont explicitement distingués.

| Table | Adresse virtuelle | Offset texte | Structure |
|---|---|---|---|
| 1 | 0x2809a21c | 0xae524 | 16 x 20 octets, texte seul |
| 2 | 0x2812b34c (base) | 0x13f658 (texte) | 16 x 24 octets, u32 identifiant puis texte de 20 octets |

- À 0x28094ff0, un chargement PC-relatif utilise le littéral à 0x28095164 (valeur 0x2809a21c). Les instructions suivantes calculent index x 5 puis x 4, soit index x 20. Le résultat est passé dans r1 à l'appel 0x2815ce04.
- À 0x2812a2b2, comparaison de l'index avec 15 ; 0x2812a2b6 charge le littéral à 0x2812a3bc (valeur 0x2812b34c). Le calcul multiplie l'index par 3 puis 8, ajoute 4 à l'adresse et passe le pointeur texte dans r1 au même appel 0x2815ce04.
- À 0x2812b154, contrôle de l'index par rapport à 15 ; 0x2812b15c charge le littéral à 0x2812b178 (valeur 0x2812b34c), puis 0x2812b15e lit l'identifiant au début de la ligne de 24 octets.
- Les 16 libellés de chaque table sont identiques dans l'original. Les deux tables et leur pas sont donc confirmés statiquement. Les écrans exacts, la longueur affichable et le comportement des microphones renommés restent à vérifier sur l'appareil.

## Autres occurrences : recherche en lecture seule

Exemples (recherche par sous-chaîne ASCII, offsets dans les entrées décodées) :

| Libellé | Entry 0 | Entry 1 | Autres entrées |
|---|---:|---:|---|
| Minotaur | 4 | 4 | 4, 11, 14 |
| Xenomorph Fuzz | 4 | 4 | 4, 11, 14 |
| 57 Dynamic | 2 | 2 | 4 |

La commande locate recherche les 16 entrées et indique les champs connus de l'Entry 0. Une occurrence textuelle ne prouve pas qu'il s'agit d'un libellé d'interface ; elle peut faire partie d'un nom technique ou d'un preset. Ne pas modifier automatiquement les autres entrées.

## Contrôles et résultats 1.1 (hors matériel)

| Test | Résultat |
|---|---|
| Reconstruction à vide, niveau zlib 9 | Identique bit à bit à l'original |
| Comparaison des Tables 1 et 2 | 823 identifiants communs |
| Analyse des CSV inchangés | 295/298 catalogue, 10/17 micros |
| Collisions nouvelles | 79 groupes, signalés par table (pas 79 modèles uniques) |
| Canary | 1 champ, 14 octets d'Entry 0 dont CRC |
| Patch complet | 1339 champs, 21275 octets d'Entry 0 dont CRC |
| Vérificateur indépendant | CRC/Fletcher/MD5 OK sur les deux sorties ; seules les zones autorisées diffèrent ; entrées 1..15 identiques |
| Test négatif | Modification hors champ autorisé avec checksums recalculés : rejetée |

MD5 observés (Python 3.13 sous Linux, zlib de l'environnement) :
- Canary : fd11178b46bd615a9eb6da4f919f4614
- Patch : 1e900c2aee83322d4afece8a7172d6c3

La version 1.1 supprime une passe redondante sur les 16 entrées, sans supprimer les vérifications de l'original et de la sortie relue. Le calcul Fletcher lui-même est inchangé ; le vérificateur indépendant utilise une somme pondérée. Pas de mesure comparative de temps, et la compression niveau 9 peut être plus lente.
Le vérificateur compare également les métadonnées HXF/L6IA et les champs autorisés à l'original. Un checksum valide ne suffit pas à garantir le démarrage du pédalier.

## Références importées

Copies non modifiées à vocation documentaire (pas de dépendances d'exécution de HxRenameLT). Les fichiers sont distribués avec les LICENSE et NOTICE de leurs dépôts respectifs, GPL-3.0-or-later ; certains liens relatifs upstream ciblent des fichiers non importés et les scripts upstream nécessitent leur environnement complet.

- [FIRMWARE_NOTES.md](helix-lt-nam/FIRMWARE_NOTES.md) : notes générales HX Stomp (wisemandenny / andreidevs).
- [HELIX_LT_FIRST_LOOK.md](helix-lt-nam/docs/research/HELIX_LT_FIRST_LOOK.md) : spécificités LT.
- [lt_port.py](helix-lt-nam/helix-lt/lt_port.py) : adresses LT.
- [hxf.py](helix-lt-nam/tools/hxf.py), [l6ia.py](helix-lt-nam/tools/l6ia.py), [l6ia_verify.py](helix-lt-nam/tools/l6ia_verify.py) : conteneur et contrôles. Attention : le pack générique hxf.py prévoit un padding non approprié au LT.
- [stage_main.py](helix-floor-nam-lite/helix-floor/floor/stage_main.py), [floor_hxf.py](helix-floor-nam-lite/helix-floor/floor/floor_hxf.py) : structures communes avec le Floor. Révision 29aea8169d93151b25db61bf1140969de9d7b916 ; les adresses Floor ne doivent pas être réutilisées directement.

Sources : https://github.com/andreidevs/helix-lt-nam et https://github.com/savedadodo/helix-floor-nam-lite.

## Validation matérielle — 14 décembre 2026

Premier canary : MD5 fd11178b46bd615a9eb6da4f919f4614. L'utilisateur a reproduit la génération et la vérification indépendante sur macOS (1 champ, 14 octets d'Entry 0, entrées 1..15 identiques). Mode de récupération 6+12 : « Entered Update Mode! ». Installation via Line 6 Updater en mode Offline ; métadonnées affichées comme indisponibles, progression normale, « Updating Helix Firmware » sur le LT. Après démarrage, Xeno LT TEST apparaît dans Distortion Mono et le son est correct selon l'utilisateur. Validation matérielle du premier canary, pas du patch intégral.

### Deuxième canary

Commande : `python3 HxRenameLT.py canary2 Helix_LT_v3.80.0_0x7d01f5efb.hxf Helix_LT_TEST2.hxf`.
Généré à partir du firmware officiel, jamais du premier canary. Xenomorph Fuzz Mono conserve son renommage de menu uniquement ; Minotaur (mono/stéréo), Brit 2204 (ampli/préampli), 4x12 Cali V30 et 57 Dynamic testent les autres champs. 7 noms courts, 11 noms de menus, 2 champs micros ; 20 champs, 278 octets différents dans Entry 0 CRC compris ; zéro collision nouvelle. Toutes les autres entrées identiques. Génération et comparaison indépendante (CRC/Fletcher/MD5, différence binaire et valeurs des champs) réussies hors matériel. MD5 c5f275c40c5276c59f6de063e0356b97. Test matériel du canary2 : installation, démarrage, effets mono/stéréo, noms courts, amplis, préamplis, enceintes, audio et redémarrage validés. Microphone renommé sur les cabs Legacy, mais le paramètre MIC des cabs modernes affiche encore 57 Dynamic.

### Troisième canary — microphones modernes

Dans l'Entry 4 décodée (magic 0x4023245e, taille 0xcc3bc), la zone texte commence à 0x200 et mesure 0x19a77 octets. À 0x1201c, la chaîne 57 Dynamic est précédée de Mic et suivie de 421 Dynamic, 7 Dynamic, 906 Dynamic, etc. Une liste abrégée distincte commence par 57 Dyn à 0x120cd. Elle n'est pas modifiée.

Canary3 : reconstruit le canary2 à partir du stock, puis remplace uniquement 57 Dynamic par Shure SM57 (10 octets, sans déplacer de données). CRC interne DB à 0x10 recalculé sur [0x200,0x19c77), CRC d'entrée, Fletcher et MD5 de l'archive recalculés. Entry 0 strictement identique au canary2 ; 14 octets différents dans l'Entry 4 (dont 4 CRC), 14 autres entrées identiques au stock. Vérification indépendante des trois firmwares générés réussie. MD5 572b93e5af9405deb17bc87c70af8c88. Validation matérielle ultérieure : 7/7 tests réussis, dont MIC moderne et Legacy, bloc combiné, audio et redémarrage. Voir AUDIT_1.2.md. Le vérificateur CLI requiert explicitement --canary3 pour permettre cette modification de l'Entry 4 ; le patch complet reste inchangé.

```sh
python3 HxRenameLT.py canary3 Helix_LT_v3.80.0_0x7d01f5efb.hxf Helix_LT_TEST3.hxf
python3 verify_hxf.py Helix_LT_TEST3.hxf --stock Helix_LT_v3.80.0_0x7d01f5efb.hxf --canary3
```
