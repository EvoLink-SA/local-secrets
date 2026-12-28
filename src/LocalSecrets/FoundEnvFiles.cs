using System.Text.Json.Nodes;
using System.Text.RegularExpressions;

namespace LocalSecrets;

// Une recherche dans un dossier (Grep, rg, grep -r, Select-String) peut faire ressortir des lignes d'un
// .env encore en clair, que la commande ne nomme pas et qui n'a donc pas été converti avant. Ici, on lit
// chaque .env cité dans le résultat et on masque ses valeurs exactes. Le fichier n'est pas modifié :
// une recherche à la racine de plusieurs projets ne doit pas les convertir en masse.
static partial class FoundEnvFiles
{
    const int MaxFiles = 50;
    const long MaxSize = 2_000_000;

    // Chemin en tête de ligne : « a/.env:3:CLÉ=... », « a/.env-3-... », « a\.env » seul (rg --heading).
    [GeneratedRegex(@"(?m)^[> \t]*(?<p>[^\r\n]{0,400}?\.env(?:\.[A-Za-z0-9_\-]{1,40}?)?)(?=:|-\d+-|\r?$)", RegexOptions.IgnoreCase)]
    private static partial Regex PathRx();

    public static List<string> In(IEnumerable<string> texts, IReadOnlyCollection<string> folders)
    {
        var found = new List<string>();
        var seen = new HashSet<string>(StringComparer.Ordinal);
        foreach (var text in texts)
        {
            if (!text.Contains(".env", StringComparison.OrdinalIgnoreCase)) continue;
            foreach (Match m in PathRx().Matches(text))
            {
                if (!seen.Add(m.Groups["p"].Value)) continue;
                foreach (var folder in folders)
                {
                    if (Paths.Full(m.Groups["p"].Value, folder) is not { } full || !Paths.IsEnvFile(full) || Paths.IsVaultPath(full)) continue;
                    if (!found.Contains(full, Paths.Comparer)) found.Add(full);
                    break;
                }
                if (found.Count >= MaxFiles) return found;
            }
        }
        return found;
    }

    // Motifs à masquer pour les valeurs sensibles encore en clair dans ces fichiers.
    public static List<RedactPattern> Patterns(IEnumerable<string> files, ICollection<string> neverMask)
    {
        var values = new List<(string Name, string Value)>();
        foreach (var file in files)
        {
            try
            {
                if (new FileInfo(file).Length > MaxSize) continue;
                foreach (var a in EnvFile.Load(file).Assignments)
                {
                    if (a.Reference != null || neverMask.Contains(a.Key, StringComparer.OrdinalIgnoreCase)
                        || !Classifier.Classify(a.Key, a.Value, a.Annotation).Secret) continue;
                    values.Add((a.Key, a.Value));
                    // Telle qu'écrite dans le fichier, avec ses échappements (\" et \\).
                    if (a.Quote != '\0' && a.RawValue.Length > 2) values.Add((a.Key, a.RawValue[1..^1]));
                }
            }
            catch (Exception e)
            {
                Log.Write($"lecture impossible de {file}, trouvé par une recherche : {e.Message}");
            }
        }
        return Redactor.Variants(values)
            .Select(p => p with { Replacement = p.Replacement.Replace(Redactor.Mask(p.Name), OutputMasker.Marker(p.Name)) })
            .ToList();
    }
}
