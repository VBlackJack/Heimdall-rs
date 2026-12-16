[English version](../command-library-git-sync.md)

# Bibliothèque de commandes : synchronisation Git

La bibliothèque de commandes peut partager vos propres actions et leurs runbooks par un dépôt
Git, pour qu'une équipe garde une seule bibliothèque. Ouvrez la bibliothèque, puis **Synchro Git**.

## Réglages

| Réglage | Sens |
|---|---|
| Dépôt | URL `https://` ou `ssh://`, ou `utilisateur@hôte:chemin`. Rien d'autre n'est accepté (ni `http`, ni `git://`, ni `file://`, ni `ext::`). Une URL https ne peut pas porter de nom d'utilisateur ni de jeton : connectez-vous par votre gestionnaire d'identifiants. |
| Branche | `main` par défaut. |
| Nom et e-mail de l'auteur | Signent les commits. Tant qu'ils portent la valeur d'origine, l'identité Git globale (`git config --global user.name`, `user.email`) est proposée. |

Les réglages sont conservés dans `command-library-sync.json`, à côté de la bibliothèque. Heimdall garde sa propre copie du dépôt dans un dossier qu'il y crée et marque comme sien ; il n'utilise jamais un dossier que vous avez choisi ni un dépôt déjà présent, et il refait la copie si vous changez de dépôt ou de branche.

## Récupérer, Envoyer, Synchroniser

- **Récupérer** lit `command-library.json` dans le dépôt et le fusionne comme un import : le
  fichier n'est pas fiable et chaque action et chaque runbook passent par les mêmes contrôles.
  Rien de ce qui est récupéré n'est jamais exécuté, et une commande destructrice est marquée
  dangereuse quel que soit le niveau indiqué par le fichier.
- **Envoyer** écrit vos actions et vos runbooks dans ce fichier, valide et pousse. L'envoi est
  refusé, avec un message, quand le dépôt a des commits que vous n'avez pas encore récupérés.
- **Synchroniser** enchaîne une récupération, une fusion, puis un envoi.

## Quelle copie l'emporte

Une action dont la copie ici est plus récente que celle du dépôt (`updatedAt`) est conservée
telle quelle. Un runbook est comparé à ce qu'il était quand le dépôt a été d'accord avec lui
pour la dernière fois : l'exécuter ou l'importer ne compte donc jamais comme une modification.
Après une récupération, la bibliothèque dit combien d'actions et de runbooks ont été conservés et
en liste les titres ; ils partent vers le dépôt à l'envoi suivant.

## Suppressions

Supprimer une action ou un runbook est consigné dans `_deleted.json`, à la racine du dépôt, dans
la même forme que celle écrite par Heimdall C#. Une suppression faite sur un ordinateur atteint
ainsi les autres au lieu d'être annulée par leur prochaine synchronisation. Chaque entrée porte
l'identité publique et l'heure de la suppression.

- Le fichier est fusionné par union et jamais purgé : un ordinateur qui synchronise un an plus
  tard apprend quand même la suppression. Il est lu jusqu'à 4 Mio ; un fichier illisible est
  laissé exactement tel quel (il n'est jamais écrasé), aucune suppression n'est appliquée et la
  bibliothèque le dit.
- Une action est supprimée quand son `updatedAt` n'est pas postérieur à la suppression : une
  modification faite après la suppression l'emporte. Une heure de suppression postérieure à
  maintenant de plus de 5 minutes est ramenée à cette limite, si bien qu'une horloge très en
  avance ne peut pas supprimer pour toujours des modifications plus récentes.
- Un runbook n'a pas d'horodatage : il n'est supprimé que s'il est tel qu'il était quand le dépôt
  a été d'accord avec lui pour la dernière fois. Un runbook que vous avez modifié ici depuis
  (son accord enregistré diffère) survit à la suppression, tout comme une action modifiée après la
  suppression ; l'envoi suivant retire la suppression de `_deleted.json`, si bien qu'aucun autre
  ordinateur ne supprime la nouvelle copie. Un runbook sans accord enregistré (un ordinateur qui
  arrive avec une ancienne copie, une sauvegarde restaurée) n'est pas supprimé par la
  récupération et ne retire jamais une suppression pour les autres. Les suppressions ne sont
  jamais retirées par ancienneté, seulement de cette façon.
- Une suppression n'est envoyée qu'une fois : après un envoi qui l'a écrite ou confirmée, elle
  quitte la liste gardée à côté des réglages (le dépôt la détient). Elle y reste tant que le
  fichier du dépôt n'a pas pu être lu ou dépasserait 4 Mio. Dans ce dernier cas, la bibliothèque
  dit que la liste est pleine : les suppressions faites ici sont conservées et envoyées quand le
  fichier aura diminué. Vous pouvez démarrer un nouveau dépôt, ou faire réduire le fichier à la
  main par la personne qui gère le dépôt.
- Tout client Heimdall-rs qui partage une bibliothèque doit être mis à jour : un client plus
  ancien ignore le fichier et remet les éléments supprimés.

## Une application par dépôt

Heimdall C# garde dans son dépôt une arborescence de dossiers (`actions`, `batches`,
`templates`, `categories`) ; cette application garde le seul fichier `command-library.json`.
Les deux ne lisent pas le contenu l'une de l'autre : un dépôt de synchronisation appartient donc
à une seule application. Quand une récupération trouve ces dossiers dans le dépôt, la
bibliothèque vous en avertit ; utilisez un dépôt distinct pour chaque application.

## Sécurité

- Le programme `git` installé est appelé, trouvé dans le `PATH`, avec une liste d'arguments et
  jamais par un interpréteur de commandes. S'il est absent, la bibliothèque le dit.
- Seuls les transports `https` et `ssh` sont autorisés, les hooks sont désactivés, rien de ce
  qui est récupéré n'est extrait (le fichier est lu dans les objets de Git), aucune invite
  n'attend de saisie et chaque appel a une durée limite. Un appel qui dépasse sa durée est
  arrêté ; un processus qu'il a lancé (comme `ssh`) ne l'est pas et se termine de lui-même.
  Une seule synchronisation s'exécute à la fois, d'une fenêtre Heimdall à l'autre. Connectez-vous avant avec
  votre gestionnaire d'identifiants ou votre agent SSH.
- Les identifiants intégrés à une URL sont masqués dans tous les messages.
