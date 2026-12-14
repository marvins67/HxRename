# HxRenameLT 1.2 — audit du 14 décembre 2026

## Validation matérielle préalable
Les canaries 1 et 2 ont validé l'application principale, les noms courts et longs, effets mono/stéréo, amplis, préamplis, enceintes et microphones Legacy. Canary3 a été installé et testé par l'utilisateur : 7/7 (installation, SM57 moderne, SM57 Legacy, bloc combiné, autres micros inchangés, audio, redémarrage après extinction). Ce test ne validait qu'un remplacement de longueur identique.

## Catalogue
Fichier txt/trad_catalog.csv inchangé (blob 32e12cba14ee5e633eb25b10e16a82d45cde617a). Les 295 premières correspondances distinctes sont toutes utilisées ; les doublons CSV suivent la règle première définition conservée. Les 29 alertes de collision sont acceptées ; aucune troncature. Le CSV des micros est également inchangé (blob 8642c10c3b535ad84504e068318b7d5b121a3c74).

## Structure de l'Entry 4
Taille 0xcc3bc, zone contrôlée CRC à 0x200, longueur 0x19a77. En-tête de zone : nombre de chaînes (4243), longueur ; puis 4243 triples LE (offset relatif à la base des textes, CRC32 de la chaîne originale, longueur hors NUL). Base des textes 0xc8ec. Toutes les chaînes originales sont contiguës, terminées NUL et leur CRC individuel correspond. Les identifiants CRC originaux restent inchangés après renommage, conformément au canary3 matériel ; ils ne sont pas recalculés comme CRC du nouveau libellé. Le CRC global de zone est recalculé.

Les 17 noms longs et 17 courts sont dans deux groupes d'indices [2054,2085) et [2146,2156). Les zones de textes respectives de 346 et 92 octets sont reconstruites localement. Les abréviations (SM57, 421-U, SM7, e906, PR30, R-121, M160, 4038, R84, C414 XLS, U47, U67, M88TG, 52A, D112, D6, PR40) sont choisies pour tenir sans croissance. Les textes des placeholders MIC intercalés, leurs identifiants et leur ordre sont conservés, mais leurs offsets peuvent évoluer. Les autres chaînes restent identiques aux mêmes offsets. Les 6 micros Legacy sans correspondance exacte restent intacts ; aucun rapprochement forcé.

Les limites 19/8 caractères sont des garde-fous du programme, pas une mesure de la largeur écran. La table des abréviations et les longueurs modifiées restent à tester sur le matériel. Une personnalisation excédant la capacité de l'une des deux zones est refusée, y compris avec --only. Les offsets dans le rapport sont ceux des chaînes d'origine.

## Tests hors matériel
Génération depuis le firmware original MD5 7505704bd858864e38147e776b3cb7b2 ; catalogue effectif recopié depuis GitHub et contrôlé (295 premières définitions, FNV-1a 8f69a946), CSV micros normalisé identique (9f22bab2). Les sources Python du générateur et des deux vérificateurs ont les SHA Git des fichiers testés.

Résultats : 543 courts, 775 menus, 20 champs Legacy, 17 longs modernes, 17 courts modernes. Total 1372. 17/17 correspondances micros ; 295/295 catalogue ; 29 collisions ; zéro troncature. Vérification du HXF entier avec le parseur indépendant, les CRC, Fletcher et MD5 : OK. 1338 champs Entry 0 + 34 Entry 4, 14 autres entrées strictement identiques. 407 octets différents dans Entry 4, CRC compris. MD5 HXF complet 276b2cb83ead78d671f2a9ee1b513e86. Les essais négatifs (octet hors zone, identifiant altéré, modification d'un texte voisin) sont rejetés par le vérificateur de l'Entry 4. Le canary3 est reproduit à l'identique (572b93e5af9405deb17bc87c70af8c88) et passe la vérification indépendante.

```sh
python3 HxRenameLT.py patch Helix_LT_v3.80.0_0x7d01f5efb.hxf Helix_LT_RENAME_1.2.hxf
python3 verify_hxf.py Helix_LT_RENAME_1.2.hxf --stock Helix_LT_v3.80.0_0x7d01f5efb.hxf --modern-mics
```

**Patch complet expérimental, non validé matériellement.** Aucun HXF ni extrait binaire distribué dans le dépôt. Conserver le firmware officiel et la sauvegarde HX Edit.
