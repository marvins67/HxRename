# HxRenameLT v1.2.2

Version stable de référence, validée le 16 décembre 2026 sur un Helix LT réel équipé du firmware 3.80.0.

## Nouveautés depuis la 1.1

- Renommage des 17 microphones modernes, en plus des microphones Legacy reconnus.
- Noms courts de 16 octets maximum dans les menus et sur les blocs, pour éviter les défauts d'affichage des noms longs.
- Noms des microphones personnalisables : les abréviations internes sont conservées si la troisième colonne du CSV est absente.
- Catalogue et noms des microphones finalisés ; les 17 libellés du CSV micros comptent au plus 11 caractères. Les derniers débordements signalés ont été corrigés et la configuration finale a été validée par l'utilisateur.
- Vérification indépendante des entrées HXF/L6IA, des champs autorisés et des sommes de contrôle ; options `--modern-mics` et `--short-models`.

## Utilisation

Python 3.9 ou supérieur, sans dépendance externe. Exclusivement Helix LT, firmware officiel `Helix_LT_v3.80.0_0x7d01f5efb.hxf` (MD5 `7505704bd858864e38147e776b3cb7b2`).

```sh
python3 HxRenameLT.py patch Helix_LT_v3.80.0_0x7d01f5efb.hxf Helix_LT_RENAME_1.2.2.hxf
python3 verify_hxf.py Helix_LT_RENAME_1.2.2.hxf --stock Helix_LT_v3.80.0_0x7d01f5efb.hxf --modern-mics --short-models
```

Voir [LISEZMOI.txt](../LISEZMOI.txt) et [l'audit technique](AUDIT_1.2.md).

## Limites et précautions

Les noms courts identiques peuvent donner des alertes de collision ; les identifiants des modèles restent distincts. Les six microphones Legacy sans correspondance exacte restent inchangés. Cette version est validée sur l'appareil de l'utilisateur, pas sur tous les Helix. Sauvegarder presets et IR, conserver le firmware officiel et vérifier la procédure de récupération avant installation. Aucun firmware propriétaire ni HXF modifié n'est distribué. Outil non affilié à Line 6.
