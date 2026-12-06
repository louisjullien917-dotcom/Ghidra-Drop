# Sécurité
Ghidra Drop manipule des fichiers potentiellement hostiles. Il ne les exécute jamais ; seuls les décodeurs JavaScript issus d'un fichier obfusqué sont évalués, dans un processus isolé (permissions Node restreintes, mémoire et temps bornés, environnement vidé, `unshare -rn` quand disponible). Ce bac à sable n'est pas une garantie absolue.

**Pour analyser un vrai malware : utilisez une machine virtuelle sans réseau ni dossier partagé.**

## Signaler une vulnérabilité
Utilisez *Security → Report a vulnerability* du dépôt GitHub (rapport privé). Merci de ne pas publier de détails avant correction. Délai de réponse visé : 7 jours.
Versions prises en charge : la dernière version publiée.
