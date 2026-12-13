# IoTBreaker · Reporting en lecture seule

Le paquet de production transforme les rapports JSON v4 déjà disponibles en indicateurs de suivi de remédiation. Il fournit un tableau de bord imprimable, une API JSON et des métriques Prometheus. La préparation est hors ligne. Le service ne conserve que des compteurs par gravité et les horodatages du rapport courant et de sa référence éventuelle.

**Changement incompatible.** Le point d’entrée historique `--serve` quitte le programme. L’ancienne fabrique WSGI répond 410, y compris pour l’ancienne sonde de santé. Arrêtez les processus historiques et retirez leurs routes du frontal avant la migration. Déployer ce répertoire n’arrête pas une instance plus ancienne. Il n’existe plus d’accès HTTP aux sessions détaillées, aux cibles, à la base ou à une file d’exécution.

## Essai isolé

Sur un poste Linux, utilisez un compte non privilégié avec Python 3.11+, les données de fuseaux IANA et Docker Compose v2 disposant de `--wait`. Depuis la racine du dépôt, initialisez une fois le répertoire d’état. La commande refuse de remplacer un répertoire existant.

```sh
cd production
python3 manage.py init
python3 manage.py demo
python3 manage.py verify
python3 manage.py export-html
```

Ouvrez `state/dashboard.html` dans un navigateur. Cet export statique contient les agrégats en clair et la date du rapport. Il ne s’actualise pas, ne demande pas de mot de passe et reste lisible après expiration de la publication. Protégez ses copies. Supprimez-les selon votre politique de conservation.

Pour tester le service local, lancez les commandes suivantes depuis `production`.

```sh
docker compose --env-file state/runtime.env up --build -d --wait --wait-timeout 90
python3 smoke.py
```

Ouvrez [le tableau de bord local](http://127.0.0.1:8890/). Le compte de consultation est `observer`. Son mot de passe est le contenu de `state/access.token` sans le saut de ligne. Lisez-le sur le poste dans un gestionnaire de secrets ou un éditeur privé. Ne placez aucune clé dans une URL, une capture, un ticket ou une ligne de commande. Il n’y a aucun mot de passe livré par défaut.

## Publier des rapports réels

La commande d’import prend uniquement des fichiers locaux complets du générateur JSON v4.0.0. Placez les originaux dans un répertoire protégé hors du dépôt et du volume du service. L’outil n’importe ni base SQLite ni fichier de différences. Le format v4 peut omettre le fuseau. Dans ce cas, indiquez celui du poste ayant produit les rapports. Pour les deux exemples, remplacez les chemins et le fuseau par les vôtres.

```sh
python3 manage.py publish /chemin/prive/actuel.json --zone Europe/Brussels
python3 manage.py publish /chemin/prive/suivant.json --zone Europe/Brussels \
  --previous /chemin/prive/actuel.json --same-scope
python3 manage.py verify
python3 smoke.py
```

Confirmez `--same-scope` seulement après avoir vérifié que les deux bilans portent sur le même périmètre et une méthodologie comparable. Chaque publication remplace le bilan et sa référence. La référence doit être strictement antérieure. Le rapport courant doit être plus récent que le dernier rapport réel publié, sauf réimport identique. Un exemple ne peut pas écraser un bilan réel. Exécutez un seul processus de publication à la fois.

- Chaque entrée est limitée à 16 Mio et 100 000 constats. Le programme vérifie la version, les dates, les clés JSON dupliquées et la cohérence des compteurs avec les gravités déclarées. Une heure locale ambiguë ou inexistante est refusée. Les rapports différents à la même seconde sont refusés.
- Seuls les comptes `CRITICAL`, `HIGH`, `MEDIUM`, `LOW`, `INFO` et `UNKNOWN`, des dates UTC et un marqueur fictif sortent du poste de préparation. Aucune adresse, aucun identifiant de session, titre, secret ou détail de constat ne figure dans la publication.
- Le nombre de constats dépend de la couverture et peut inclure plusieurs constats sur un même équipement. Une diminution ne suffit pas à démontrer la correction d’un problème.
- L’import vérifie le schéma et la cohérence interne. Il ne vérifie pas l’auteur des rapports. Le fichier final est écrit par remplacement atomique et authentifié par HMAC-SHA-256. Un compte ayant accès à la clé pourrait produire un nouveau fichier valide. Conservez les sources et les preuves de validation séparément.

## Exploitation

| Chemin | Accès | Comportement |
| --- | --- | --- |
| `/healthz` | Local, public | Processus vivant |
| `/readyz` | Local, public | 200 si le bilan et les clés sont valides et à jour, sinon 503 |
| `/` | Authentifié | Tableau de bord en français, sans JavaScript |
| `/api/v1/summary` | Authentifié | JSON `iotbreaker.summary/1` |
| `/metrics` | Authentifié | Compteurs par gravité et marqueur de démo, date de génération en secondes Unix |

Les clients utilisent HTTP Basic avec le compte `observer` ou un jeton Bearer lu dans un coffre. Seuls GET et HEAD sont acceptés. Les paramètres de requête sont refusés. Les journaux applicatifs indiquent le type d’accès et le code HTTP. Ils ne permettent pas une attribution individuelle.

La publication expire 720 heures après la date du rapport par défaut. Configurez `REPORT_MAX_AGE_HOURS` de 1 à 8760 puis recréez le conteneur pour changer ce seuil. Un rapport trop ancien, invalide ou daté de plus de cinq minutes dans le futur rend la consultation indisponible. Surveillez la disponibilité de `/readyz`, les 401 et les 503. Isolez les séries `demo="true"` dans votre supervision.

- La rotation avec `python3 manage.py rotate-token` invalide le précédent jeton pour les requêtes suivantes. Actualisez le coffre des lecteurs. Les navigateurs peuvent garder les anciens accès Basic jusqu’à fermeture des fenêtres. La rotation ne supprime pas les copies exportées.
- Le volume est monté en lecture seule avec les droits du compte hôte. Les fichiers d’état privés sont réservés au propriétaire. Ne montez ni le dépôt complet, ni un répertoire de rapports, ni le socket Docker. Le profil cible Docker Linux classique. Avec un mode rootless ou des UID remappés, vérifiez l’identité effective et les permissions avant de continuer.
- L’image ne contient que le serveur, la validation de la synthèse, la présentation et la dépendance HTTP. L’image de base est fixée par empreinte et le paquet Python par version et SHA-256. Réévaluez les deux avant chaque livraison. Conservez une copie vérifiée de l’image de la dernière version validée.
- La publication Docker est liée à la boucle locale. Ne l’exposez jamais directement à Internet. Un partage en équipe nécessite un frontal HTTPS contrôlé avec SSO, limitation des requêtes, journalisation nominative et filtrage réseau. Faites valider la configuration sur l’hôte cible. Une seule clé de lecture est disponible pour ce profil.

## Reprise et vérification

Conservez une sauvegarde chiffrée hors du dépôt de la synthèse, de sa clé et de la configuration. Testez la reprise sur un poste isolé. Arrêtez le service avec `docker compose --env-file state/runtime.env stop`. Restaurez le couple `summary.json` et `summary.key` de la même sauvegarde, avec les permissions du bon propriétaire. Vérifiez la date, exécutez `python3 manage.py verify`, renouvelez le jeton et redémarrez. Lancez `python3 smoke.py`. En cas de suspicion sur la clé, initialisez un nouvel état dans un répertoire privé vide et republiez depuis des rapports vérifiés. Ne réactivez pas l’ancienne API.

Les tests hors ligne fonctionnent avec `python3 -m unittest -v` depuis ce répertoire. Pour une validation locale sans Docker, utilisez un environnement virtuel et installez uniquement `requirements.txt` de ce répertoire avec `python -m pip install --only-binary=:all: --no-deps --require-hashes -r requirements.txt`. Puis lancez `python viewer.py`. L’intégration continue vérifie aussi la lecture sur le conteneur, le changement de clé de consultation et le redémarrage avec des données synthétiques.
