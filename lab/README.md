# IoTBreaker Pentest Lab

Quatre exercices sur table pour travailler en binôme sur des situations IoT fictives. Les équipements sont des fiches de scénario. Les décisions modifient uniquement les observations présentées dans le navigateur. L'application n’accepte ni hôte, ni adresse, ni identifiant réel. Elle ne contient aucune sonde et ne charge aucun module du moteur historique.

## Ouvrir le laboratoire

- Pour essayer la version source, ouvrez `lab/index.html` dans une copie locale du dépôt avec un navigateur récent.
- Pour préparer un fichier unique, exécutez `python3 lab/build.py` depuis la racine du dépôt. Ouvrez ensuite `lab/dist/IoTBreaker-Pentest-Lab.html`. Ce fichier contient les quatre scénarios et les styles. Vous pouvez le transmettre à votre binôme avant la séance.
- Une archive du fichier autonome et de son empreinte est également disponible dans les exécutions réussies du workflow **Pentest Lab** pendant 30 jours.

La construction utilise uniquement la bibliothèque standard de Python. L’exécution de l’exercice ne requiert ni installation ni serveur. Le navigateur doit autoriser JavaScript, l’ouverture des fichiers locaux et, pour les sauvegardes, les téléchargements.

## Animer une séance

| Mission | Durée indicative | Décision à justifier |
| --- | --- | --- |
| Serre connectée | 8 min | Distinguer une mesure ancienne d’une falsification prouvée |
| Consignes de retrait | 10 min | Distinguer une décision d’accès d’un effet physique |
| Chambre froide | 12 min | Déterminer ce que couvre réellement une trace d’alerte |
| Éclairage urbain | 12 min | Distinguer réception, approbation et application d’une version |

1. **Mandat**. Lisez la règle et le périmètre. Sélectionnez les deux équipements inclus. Une erreur de périmètre bloque la suite jusqu’à correction.
2. **Red Team**. Lisez le signalement, choisissez les deux pièces qui l’éclairent et retenez une conclusion défendable. Cliquez sur **Transmettre le constat**. Les réponses sont alors figées.
3. **Passage de relais**. Une fois la phase Blue Team affichée, cliquez sur **Sauvegarder**. Transmettez le JSON au binôme par votre canal habituel. Sur son appareil, le binôme utilise **Reprendre** dans sa copie du laboratoire. Pour un exercice en solo, continuez directement.
4. **Blue Team**. Relisez les pièces, choisissez une correction et lancez la simulation. La mesure choisie détermine les résultats qui pourront être observés.
5. **Contre-audit**. Rejouez le cas témoin et le cas limite. Le verdict devient disponible lorsque les deux observations sont présentes. Distinguez contrôle validé, écart persistant et preuves insuffisantes.
6. **Restitution**. Après clôture, le corrigé détaille le barème et la suite recommandée. Utilisez **Imprimer / PDF** et sélectionnez l’enregistrement au format PDF, papier A4 et en-têtes du navigateur désactivés. L’onglet **Rapports** récapitule les missions terminées en mémoire.

Pour le débriefing, demandez au binôme de citer la preuve qui a déterminé son verdict, ce qui resterait à établir et la condition qui permettrait une clôture technique.

## Évaluer et sauvegarder

Le mandat vaut 10 points au premier essai. Les deux pièces valent 10 points chacune. La conclusion en vaut 20, la correction en vaut 25 et l’interprétation du contre-audit en vaut 25. Une équipe peut obtenir 100 points en démontrant que le correctif proposé laisse subsister un écart.

La sauvegarde JSON `iotbreaker.lab/1` conserve une mission et sa suite de décisions validées. Les réponses cochées mais non soumises ne sont pas incluses. Le moteur rejoue les étapes et recalcule les points à chaque ouverture. Les champs supplémentaires, les références hors catalogue, les étapes incohérentes et les fichiers de plus de 8 Kio sont refusés. Un remplacement de mission requiert confirmation. Les autres missions restent en mémoire.

Enregistrez chaque session que vous souhaitez conserver avant de fermer ou de recharger la page. Pour réunir les résultats du binôme sur un appareil, importez le dernier JSON de chacune des quatre missions. Il ne peut y avoir qu’une version de chaque mission en mémoire.

Le mandat est pédagogique. Il ne confère aucune autorisation sur un équipement réel. Le corrigé figure dans le code livré et il est possible de reconstruire manuellement un parcours valide. Les rapports ne sont ni signés ni nominatifs. Utilisez le laboratoire comme support de formation.

## Vérifier le code

Depuis `lab`, utilisez Node.js 22+ et Python 3.12 dans un environnement de test.

```sh
node --test tests/engine.test.cjs
python3 build.py
python3 -m pip install playwright
python3 -m playwright install chromium
python3 tests/browser.py
```

La variable facultative `CHROME_BIN` désigne un navigateur Chromium déjà disponible. Les tests emploient des contextes hors ligne indépendants. Ils vérifient les quatre passages de relais, la validation des imports, le rapport de deux pages, le refus du hors-périmètre, la présentation mobile et l’absence de requête réseau. Les tests du moteur couvrent les 648 combinaisons de preuves, conclusions, mesures et verdicts pour un mandat accepté du premier coup.
