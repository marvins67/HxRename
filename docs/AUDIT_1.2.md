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

## Correctif 1.2.1 — noms courts dans les menus

Le test matériel de la 1.2 confirme le démarrage et le renommage des effets et amplis, mais des fragments de catégories et des caractères parasites apparaissent après certains noms longs dans les listes. La cause exacte dans la routine graphique n'est pas établie. L'utilisateur choisit d'utiliser les noms courts partout pour les modèles, sans modifier les CSV. Les commandes patch/analyze utilisent donc la colonne 3 (ou colonne 2 si absente, limitée à 16) également dans les menus. Le champ menu reste de 26 octets ; les autres données ne changent pas. Les trois canaries et les microphones gardent leurs règles antérieures.

Génération depuis le firmware officiel et vérification indépendante réussies : 295/295 catalogue, 17/17 micros, 543 noms courts, 771 menus, 54 champs micros, 1 368 champs modifiés. 33 alertes de collisions (28 courts, 5 menus), zéro troncature. Tous les 1 056 noms de menus ont au plus 16 octets. L'Entry 4 et les 15 entrées autres que l'Entry 0 sont identiques à celles du patch 1.2 (14 entrées identiques au stock). MD5 HXF 3dd652830edd97d2429cb1bfa193b4c9. Nouvelle option de vérification --short-models. Validation matérielle du correctif à effectuer.

## Validation matérielle de la 1.2.1 — 15 décembre 2026

L'utilisateur confirme que l'installation et le fonctionnement du Helix LT sont corrects, y compris les renommages des modèles et microphones. Les défauts d'affichage des modèles de la 1.2 sont résolus. Seul un débordement visuel de certains noms de microphones subsiste ; le fonctionnement n'est pas affecté. La 1.2.1 est la version de référence validée sur son appareil.

## Correctif 1.2.2 — noms de microphones personnalisés

Le CSV des microphones a été raccourci par l'utilisateur (blob fff801b277d50bbb03b37c5cfdb9d44948237b7e). Le catalogue reste inchangé (blob 32e12cba14ee5e633eb25b10e16a82d45cde617a). La version 1.2.1 réutilisait un nom long personnalisé comme nom abrégé en l'absence de troisième colonne, ce qui pouvait dépasser 8 caractères et bloquer la génération. Depuis la 1.2.2, la troisième colonne facultative reste prioritaire ; sinon l'abréviation interne du modèle est conservée indépendamment du nom long. Les protections de longueur, de capacité et d'intégrité sont inchangées.

Génération depuis le firmware officiel avec les nouvelles valeurs du CSV et les 295 premières correspondances du catalogue, puis comparaison indépendante avec --modern-mics --short-models : réussies. 295/295 catalogue, 17/17 micros, 1334 champs Entry 0 et 34 champs Entry 4 ; 33 alertes, zéro troncature. MD5 a4d3f976899bcbff44e0d8a06310a1c0. Comparaison supplémentaire avec la 1.2.1 (MD5 3dd652830edd97d2429cb1bfa193b4c9) : 72 octets différents dans Entry 0 (6 champs Legacy et CRC), 445 dans Entry 4 (7 libellés modernes, offsets, longueurs, remplissage et CRC). Toutes les autres chaînes, tous les identifiants de chaînes et les 17 abréviations de l'Entry 4 sont préservés. Les champs non micro de l'Entry 0 et les 14 autres entrées restent identiques. Longueur maximale des noms modernes : 13 caractères. Le débordement visuel doit être vérifié sur l'appareil ; la largeur affichée dépend aussi de la police. Aucun CSV modifié par ce correctif.

## Validation matérielle finale — 16 décembre 2026

La première génération 1.2.2 a encore présenté un défaut de largeur pour Beyerdyn M160 et Sennhsr MD421 (première lettre déformée sur les photos fournies). L'utilisateur a ensuite raccourci neuf libellés du CSV : Senn MD421, Senn e906, Heil PR30, Royer R121, Beyer M160, AKG C414, Neum U47, Beyer M88 et Heil PR40. Les 17 noms du CSV font au plus 11 caractères. Il confirme que le firmware obtenu avec ces dernières modifications (nommé 1.2.2b pendant les essais) fonctionne correctement. Il devient la configuration stable de référence de HxRenameLT 1.2.2 pour son Helix LT 3.80.0.

Références exactes de la configuration finale avant mise à jour documentaire : commit 38a26608bdc68dd6bfaa0fb5596ba0eb456b2154 ; catalogue a4c3816cc8130a34c70a5b4a0bc6d2d88acedab2 ; micros b7e29273dfdc560d0817b65519edbe1ce57da7d5 ; générateur 064a5ae1be4aea1ee9a8abbfbeab1b72c33ab9c8. Le catalogue contient toujours 295 définitions distinctes ; le seul changement de valeur effective depuis ecf67ae est le nom long de Jet Flanger (A/DA Flanger Inspired), sans changement du nom court. Aucun code ni CSV modifié lors de cette mise à jour documentaire. Les anciens rapports et MD5 sont conservés comme résultats historiques. Pas de nouvelle génération binaire ni de nouveau MD5 HXF calculé à cette étape ; la validation finale est celle rapportée par l'utilisateur sur le matériel. Les vérifications locales restent requises avant toute installation.
