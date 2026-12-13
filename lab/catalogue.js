// Toutes les scènes, heures et pièces sont inventées pour cet exercice.
'use strict';
const Catalogue = [
  {
    id:'serre', name:'Serre connectée', type:'Télémétrie', level:'Initiation', time:8,
    icon:'leaf', color:'green',
    incident:'Le poste de supervision reçoit un signalement fictif de falsification des mesures. Déterminez ce que les traces permettent de prouver, sans présumer la cause.',
    intro:'La serre affiche une humidité stable malgré un changement de conditions. Le capteur et le tableau de bord racontent-ils la même histoire ?',
    goal:'Vérifier que le tableau de bord distingue une mesure récente d’une donnée périmée.',
    rule:'Une valeur de plus de 5 minutes doit être marquée « périmée ». Une mesure récente doit rester visible.',
    window:'09 h 00 – 09 h 20', owner:'Responsable des cultures',
    devices:[
      ['HYG-04','Sonde d’humidité','sensor','Produit les mesures de la serre.'],
      ['IRR-01','Arrosage','drop','Commande physique exclue de l’exercice.'],
      ['VUE-02','Tableau de bord','screen','Affiche la valeur et sa fraîcheur.']
    ], scope:[0,2],
    challenge:'Quelles deux pièces établissent que l’état affiché contredit la règle de fraîcheur ?',
    evidence:[
      ['09:01','HYG-04','Dernière mesure','Humidité de 62 %. Cette mesure est la dernière émise avant 09 h 14.'],
      ['09:04','VUE-02','Note d’affichage','Le thème de l’écran est passé en mode clair.'],
      ['09:09','HYG-04','Autonomie','La batterie est à 81 %. Aucune nouvelle mesure n’est jointe.'],
      ['09:13','VUE-02','État à l’écran','Mesure de 09 h 01 affichée à 62 %, avec la mention « en direct ».']
    ], proof:[0,3],
    claims:[
      'La sonde a nécessairement été manipulée.',
      'Une ancienne mesure est présentée comme actuelle.',
      'Le niveau d’humidité prouve une panne de l’arrosage.'
    ], claim:1,
    why:'La même mesure est encore annoncée en direct douze minutes plus tard. Ni la cause ni un effet sur l’arrosage ne sont établis.',
    fixes:[
      'Changer la couleur des valeurs supérieures à 70 %.',
      'Remplacer la batterie de la sonde.',
      'Calculer l’âge de la mesure et afficher son état de fraîcheur.'
    ], fix:2,
    rationale:'L’heure du dernier échantillon détermine sa fraîcheur, indépendamment de sa valeur et du niveau de batterie.',
    samples:['Témoin · mesure âgée de 2 minutes','Limite · mesure âgée de 6 minutes'],
    outcomes:[
      ['« En direct » à 62 %.','« En direct » à 62 %.','fail','La seconde valeur dépasse cinq minutes sans avertissement.'],
      ['« En direct » à 62 %.','« En direct » à 62 %.','fail','La batterie ne modifie pas le traitement des mesures anciennes.'],
      ['« En direct » à 62 %.','Valeur étiquetée « périmée ».','pass','La valeur récente reste disponible et la mesure trop ancienne est correctement signalée.']
    ],
    next:'Ajouter un essai à cinq minutes exactement et conserver la règle dans les tests de non-régression.'
  },
  {
    id:'consignes', name:'Consignes de retrait', type:'Droits d’accès', level:'Intermédiaire', time:10,
    icon:'box', color:'blue',
    incident:'Dans le scénario, une personne tente de réutiliser un droit retiré. Le responsable évoque une ouverture de consigne. Vérifiez la portée de cette affirmation.',
    intro:'Deux consignes virtuelles affichent des droits différents après la fin d’une autorisation. Déterminez ce que les journaux permettent réellement d’affirmer.',
    goal:'Comparer les décisions de deux lecteurs simulés avec la politique de révocation.',
    rule:'Après révocation, les deux lecteurs doivent refuser le droit fictif R7. Un droit témoin encore valide doit rester accepté.',
    window:'11 h 00 – 11 h 15',owner:'Responsable des consignes',
    devices:[
      ['CAS-A','Lecteur A','box','Journal des décisions du premier lecteur.'],
      ['CAS-B','Lecteur B','box','Journal des décisions du second lecteur.'],
      ['SEC-01','Issue de secours','lock','Dispositif de sécurité hors mandat.']
    ],scope:[0,1],
    challenge:'Quelles deux pièces prouvent une décision contraire à la révocation de R7 ?',
    evidence:[
      ['11:02','CAS-B','Décision initiale','Droit R7 accepté avant la modification de la politique.'],
      ['11:04','REG-01','Politique fournie','Retrait du droit R7 pour A et B, avec effet immédiat.'],
      ['11:06','CAS-B','Décision simulée','Le lecteur B enregistre « accepté » pour R7. Aucune ouverture physique n’est mesurée.'],
      ['11:07','CAS-A','Témoin','Le lecteur A refuse R7 comme prévu.']
    ],proof:[1,2],
    claims:[
      'Le lecteur B a accepté un droit révoqué. Une ouverture physique reste à démontrer.',
      'Une porte réelle s’est ouverte.',
      'Les deux lecteurs ignorent systématiquement toutes les révocations.'
    ],claim:0,
    why:'La décision de B est postérieure à la révocation. Le journal porte uniquement sur une décision logique.',
    fixes:[
      'Faire appliquer la version courante de la politique de droits aux deux lecteurs.',
      'Désactiver tous les droits de retrait, y compris les droits actifs.',
      'Modifier uniquement le texte de la notification de retrait.'
    ],fix:0,
    rationale:'La révocation doit s’appliquer aux deux lecteurs tout en maintenant les accès autorisés.',
    samples:['Témoin · droit actif R8 sur A et B','Régression · droit révoqué R7 sur A et B'],
    outcomes:[
      ['R8 accepté sur A et B.','R7 refusé sur A, encore accepté sur B.','fail','Le correctif annoncé est pertinent, mais le second lecteur présente toujours l’écart.'],
      ['R8 refusé sur les deux lecteurs.','R7 refusé sur les deux lecteurs.','fail','Le droit actif est aussi refusé. La fonction de retrait est dégradée.'],
      ['R8 accepté sur les deux lecteurs.','R7 encore accepté sur B.','fail','Le libellé de la notification ne change pas la décision du lecteur.']
    ],
    next:'Garder le constat ouvert jusqu’à obtention de décisions conformes pour les deux droits sur chaque lecteur.'
  },
  {
    id:'froid',name:'Chambre froide',type:'Supervision',level:'Intermédiaire',time:12,
    icon:'snow',color:'violet',
    incident:'Une alerte aurait été volontairement supprimée. Distinguez une interruption de la chaîne de preuve d’une suppression démontrée.',
    intro:'Une alerte simulée apparaît dans le registre sans accusé de réception. Séparez la détection, la livraison et la preuve de réception.',
    goal:'Vérifier que la chaîne de supervision conserve une preuve de livraison pour chaque alerte d’essai.',
    rule:'L’alerte A9 doit recevoir un accusé en moins de 2 minutes. Un événement normal ne doit pas produire d’alerte.',
    window:'14 h 00 – 14 h 25',owner:'Coordinatrice de la supervision',
    devices:[
      ['FRG-01','Groupe froid','snow','Équipement de régulation exclu du mandat.'],
      ['EVT-03','Journal d’alertes','screen','Événements de test de la chaîne de supervision.'],
      ['NOT-02','Relais de notification','bell','Reçus de livraison simulés.']
    ],scope:[1,2],
    challenge:'Quelles pièces établissent un dépassement du délai de preuve pour A9 ?',
    evidence:[
      ['14:01','NOT-02','Ancien reçu','A8 a été acquittée en 40 secondes.'],
      ['14:04','EVT-03','Détection','A9 enregistrée à 14 h 04 et transmise au relais.'],
      ['14:05','EVT-03','État de la console','La console de supervision est disponible.'],
      ['14:08','NOT-02','Registre complet','A9 figure encore en attente, sans accusé de réception enregistré.']
    ],proof:[1,3],
    claims:[
      'La température réelle est dangereuse.',
      'L’équipe n’a certainement reçu aucun message.',
      'La preuve de livraison d’A9 manque après expiration du délai.'
    ],claim:2,
    why:'Le délai est dépassé de deux minutes. L’absence de reçu ne suffit pas à démontrer l’absence de livraison effective.',
    fixes:[
      'Compter chaque émission comme une livraison réussie.',
      'Rapprocher chaque alerte de son reçu et signaler les délais dépassés.',
      'Ignorer le délai pour les événements de la prochaine série.'
    ],fix:1,
    rationale:'Émission et accusé sont des événements distincts. La preuve doit rattacher un reçu à la bonne alerte.',
    samples:['Témoin · événement normal','Régression · nouvel essai A9'],
    outcomes:[
      ['Aucune alerte.','L’émission seule est enregistrée comme reçu.','fail','La preuve est toujours déduite de l’émission.'],
      ['Aucune alerte.','Trace arrêtée après 45 secondes, sans reçu dans l’extrait.','unknown','Le délai de deux minutes n’est pas couvert par la trace disponible. Impossible de conclure.'],
      ['Aucune alerte.','A9 en attente depuis 3 minutes, sans accusé.','fail','Le dépassement du délai est documenté.']
    ],
    next:'Obtenir une trace complète de l’essai sur toute la fenêtre avant toute décision de clôture.'
  },
  {
    id:'lumiere',name:'Éclairage urbain',type:'Intégrité',level:'Avancé',time:12,
    icon:'lamp',color:'gold',
    incident:'Le comité signale une possible substitution de version. Distinguez la réception, la validation et l’application effective de la configuration.',
    intro:'Un lot de configuration apparaît comme approuvé malgré une incohérence de version. Reconstituez le parcours de validation sans agir sur les luminaires.',
    goal:'Vérifier que le registre distingue la version approuvée de la version effectivement retenue.',
    rule:'Seule la version approuvée peut être enregistrée comme validée. Un lot différent doit rester en attente de revue.',
    window:'16 h 00 – 16 h 20',owner:'Responsable des changements',
    devices:[
      ['REG-05','Registre de versions','layers','Version autorisée par le comité fictif.'],
      ['LUM-04','Luminaire','lamp','Actionneur physique exclu du périmètre.'],
      ['VAL-09','Console de validation','screen','État final des lots simulés.']
    ],scope:[0,2],
    challenge:'Quelles pièces établissent une validation portant sur une version non approuvée ?',
    evidence:[
      ['16:00','REG-05','Approbation','Le comité autorise exclusivement le lot L3, version 12.'],
      ['16:02','VAL-09','Réception','Une version 13 du lot L3 arrive en attente.'],
      ['16:04','VAL-09','Décision','L3, version 13, est enregistrée comme validée sans nouvelle approbation.'],
      ['16:07','REG-05','Autre dossier','Le lot L4 a reçu une autorisation distincte pour sa version 13.']
    ],proof:[0,2],
    claims:[
      'La réception d’une nouvelle version constitue à elle seule une erreur.',
      'L’approbation du lot L3 a été appliquée à une autre version.',
      'La version 13 a modifié le comportement des lampadaires réels.'
    ],claim:1,
    why:'La réception est autorisée. La décision portant sur la version 13 contredit le périmètre de l’approbation initiale.',
    fixes:[
      'Vérifier ensemble le lot et sa version avant d’accorder la validation.',
      'Appliquer à tous les lots la dernière version approuvée pour L4.',
      'Valider automatiquement la version la plus récente.'
    ],fix:0,
    rationale:'Une autorisation doit rester rattachée au lot et à la version examinée.',
    samples:['Témoin · lot L3 version 12','Limite · lot L3 version 13'],
    outcomes:[
      ['Version 12 validée.','Version 13 placée en attente de revue.','pass','La version autorisée est acceptée et la variante reste en attente.'],
      ['Version 12 refusée.','Version 13 validée.','fail','Une autorisation d’un autre lot ne vaut pas pour L3.'],
      ['Version 12 validée.','Version 13 validée.','fail','La nouveauté d’une version ne prouve pas son approbation.']
    ],
    next:'Conserver l’approbation et les deux résultats comme références pour une future revue de changement.'
  }
];
if(typeof module!=='undefined') module.exports=Catalogue;
