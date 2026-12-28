using System.Text;
using System.Text.RegularExpressions;

namespace LocalSecrets;

// Masquage générique : repère dans une sortie les paires clé/valeur et les formes de secrets,
// sans connaître les valeurs à l'avance (.env distant, docker inspect, printenv, réponse d'API...).
// Les valeurs masquées ne sont stockées nulle part.
static partial class OutputMasker
{
    public static string Marker(string name) => $"[masqué:{name}]";

    static readonly Regex[] PairPatterns = [JsonPairRx(), QuotedEnvRx(), YamlRx(), AssignQuotedRx()];
    static readonly Regex[] LatePairPatterns = [IniRx(), ConnStrRx()];

    public static string Mask(string text, ICollection<string> neverMask, ISet<string> hits)
    {
        if (string.IsNullOrEmpty(text)) return text;
        var r = PrivateKeyBlockRx().Replace(text, _ => Hit(hits, "CLE_PRIVEE"));
        r = Classifier.KnownTokenInTextRx().Replace(r, _ => Hit(hits, "JETON"));
        r = Classifier.JwtInTextRx().Replace(r, _ => Hit(hits, "JETON"));
        r = UrlPasswordRx().Replace(r, m => Classifier.IsIgnorableValue(m.Groups["v"].Value) ? m.Value : Swap(m, Hit(hits, "MOT_DE_PASSE_URL")));
        foreach (var rx in PairPatterns) r = rx.Replace(r, m => Pair(m, neverMask, hits, tableRow: false));
        r = MaskAssignments(r, neverMask, hits);
        foreach (var rx in LatePairPatterns) r = rx.Replace(r, m => Pair(m, neverMask, hits, tableRow: false));
        // .pgpass (hôte:port:base:utilisateur:mot de passe) et .netrc (machine ... password X).
        r = PgpassRx().Replace(r, m => Classifier.IsIgnorableValue(m.Groups["v"].Value) || m.Groups["v"].Value == "*" ? m.Value : Swap(m, Hit(hits, "MOT_DE_PASSE_PGPASS")));
        if (NetrcContextRx().IsMatch(r))
            r = NetrcRx().Replace(r, m => Classifier.IsIgnorableValue(m.Groups["v"].Value) ? m.Value : Swap(m, Hit(hits, "MOT_DE_PASSE_NETRC")));
        // Tableau « NOM   valeur » (Get-ChildItem env:) : la valeur doit en plus avoir l'air d'un secret.
        r = TableRx().Replace(r, m => Pair(m, neverMask, hits, tableRow: true));
        return r;
    }

    // CLÉ=valeur sans guillemets (.env, printenv, set, --password=...). La fin de la valeur dépend de
    // ce qui l'entoure : un mot de passe peut contenir « , », « & », « ( »..., mais « ?token=x&user=y »,
    // « f(password=x, y) » et « "CLÉ=x" » s'arrêtent avant.
    static string MaskAssignments(string text, ICollection<string> neverMask, ISet<string> hits)
    {
        StringBuilder? sb = null;
        var done = 0;
        for (var m = AssignKeyRx().Match(text); m.Success;)
        {
            var start = m.Index + m.Length;
            var end = AssignedValueEnd(text, m, start);
            var key = m.Groups["k"].Value;
            if (end > start && IsMaskable(key, text[start..end], neverMask, valueMustLookSecret: false))
            {
                sb ??= new StringBuilder(text.Length);
                sb.Append(text, done, start - done).Append(Hit(hits, key));
                done = end;
            }
            m = AssignKeyRx().Match(text, Math.Max(end, start));
        }
        return sb == null ? text : sb.Append(text, done, text.Length - done).ToString();
    }

    const string Delimiters = "\"'`,;&|<>()[]{}";

    static int AssignedValueEnd(string text, Match m, int start)
    {
        var end = start;
        // Une espace termine la valeur, sauf dans un $(...) : CLÉ=/run/user/$(id -u hermes)/bus.
        for (var command = 0; end < text.Length && end - start < 4000; end++)
        {
            var c = text[end];
            if (c is '\r' or '\n' || (char.IsWhiteSpace(c) && command == 0)) break;
            if (c == '(' && (command > 0 || (end > start && text[end - 1] == '$'))) command++;
            else if (c == ')' && command > 0) command--;
        }

        var key = m.Groups["k"].Value;
        var before = m.Index == 0 ? '\n' : text[m.Index - 1];
        var wholeWord = (Classifier.OutputNameKind(key) == Classifier.NameKind.Strong || !key.Any(char.IsLower)) && before is not ('?' or '&');
        var lineStart = m.Index == 0 ? 0 : text.LastIndexOf('\n', m.Index - 1, Math.Min(m.Index, 2001)) + 1;
        lineStart = Math.Max(lineStart, m.Index - 2000);   // ligne énorme (JS minifié) : contexte proche seulement
        var prefix = text.AsSpan(lineStart, m.Index - lineStart);
        // Dans un appel, un objet ou une balise encore ouverts, les délimiteurs reprennent leur sens.
        if (wholeWord && (Open(prefix, '(', ')') || Open(prefix, '{', '}') || Open(prefix, '[', ']') || Open(prefix, '<', '>'))) wholeWord = false;
        if (!wholeWord)
        {
            var cut = text.AsSpan(start, end - start).IndexOfAny(Delimiters);
            // Valeur qui commence par un délimiteur : rien à prendre.
            return cut < 0 ? end : start + cut;
        }
        // Guillemet ouvert avant la clé : la valeur s'arrête au guillemet fermant.
        foreach (var q in "\"'`")
        {
            if (prefix.Count(q) % 2 == 0) continue;
            var close = text.IndexOf(q, start, end - start);
            if (close >= 0) end = close;
        }
        // « password=x,db=y » : la paire suivante commence après la virgule.
        var next = NextPairRx().Match(text, start, end - start);
        return next.Success ? next.Index : end;
    }

    static bool Open(ReadOnlySpan<char> prefix, char open, char close) => prefix.Count(open) > prefix.Count(close);

    static string Pair(Match m, ICollection<string> neverMask, ISet<string> hits, bool tableRow)
    {
        var key = m.Groups["k"].Value;
        var v = m.Groups["v"];
        var strict = tableRow;
        if (m.Groups["f"] is { Success: true } f)
        {
            // « src/a.ts:12: password: valeur » : dans du code, sans guillemets, c'est un type ou une variable.
            if (CodeFileRx().IsMatch(f.Value) && m.Value[v.Index - m.Index - 1] is not ('"' or '\'')) return m.Value;
            // Documentation, script : le nom seul ne suffit pas.
            strict |= TextFileRx().IsMatch(f.Value);
        }
        return IsMaskable(key, v.Value, neverMask, strict) ? Swap(m, Hit(hits, key)) : m.Value;
    }

    // Masqué seulement si le nom est celui d'un secret ou si la valeur a une forme de secret connue
    // (voir Classifier.IsSecretPair) : jamais sur la seule allure de la valeur.
    static bool IsMaskable(string key, string raw, ICollection<string> neverMask, bool valueMustLookSecret)
    {
        if (neverMask.Contains(key, StringComparer.OrdinalIgnoreCase)) return false;
        // « local-secrets : ... » est le préfixe des messages de l'outil, et « # local-secrets: ignore »
        // son marqueur : le mot « secret » du nom ne fait pas de la suite une valeur à cacher.
        if (key.StartsWith("local-secrets", StringComparison.OrdinalIgnoreCase)) return false;
        var value = raw.Trim().Trim('"', '\'').Replace("\\\"", "\"").Replace("\\\\", "\\");
        // Fin de ligne échappée d'une chaîne de code ("CLÉ=valeur\n") : elle ne fait pas partie de la valeur.
        value = EscapedNewlineRx().Replace(value, "");
        if (Classifier.IsIgnorableValue(value)) return false;
        value = WithoutTrailingSyntax(value);
        if (value.Length == 0) return false;
        // Valeur vide suivie de syntaxe (« password=;cmd », « a==b ») : seule une vraie allure de secret compte.
        if (",;&|>)]}".Contains(value[0]) && !Classifier.IsPasswordLike(value) && !Classifier.IsHighEntropy(value)) return false;
        if (value[0] == '=') value = value.TrimStart('=');
        return Classifier.IsSecretPair(key, value, valueMustLookSecret);
    }

    // Ponctuation de code après la valeur (« None, », « x); ») : ignorée pour juger la valeur, masquée avec elle.
    static string WithoutTrailingSyntax(string v)
    {
        while (v.Length > 0)
        {
            var c = v[^1];
            var open = c switch { ')' => '(', ']' => '[', '}' => '{', _ => '\0' };
            if (",;\"'`&|>".Contains(c) && !(c == '>' && v[0] == '<')) v = v[..^1];
            else if (open != '\0' && v.AsSpan().Count(c) > v.AsSpan().Count(open)) v = v[..^1];
            else break;
        }
        return v;
    }

    static string Swap(Match m, string replacement)
    {
        var v = m.Groups["v"];
        var start = v.Index - m.Index;
        return m.Value[..start] + replacement + m.Value[(start + v.Length)..];
    }

    static string Hit(ISet<string> hits, string name)
    {
        hits.Add(name);
        return Marker(name);
    }

    [GeneratedRegex(@"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z0-9 ]*PRIVATE KEY-----|\z)")]
    private static partial Regex PrivateKeyBlockRx();

    [GeneratedRegex(@"[a-zA-Z][a-zA-Z0-9+.\-]*://[^/\s:@'""]*:(?<v>[^\s/'""]+)@")]
    private static partial Regex UrlPasswordRx();

    // "clé": "valeur"
    [GeneratedRegex(@"""(?<k>[0-9]*[A-Za-z_][A-Za-z0-9_.\-]{0,60})""\s*:\s*""(?<v>(?:[^""\\\r\n]|\\.){1,4000})""")]
    private static partial Regex JsonPairRx();

    // "CLÉ=valeur" (liste Env de docker inspect)
    [GeneratedRegex(@"""(?<k>[0-9]*[A-Za-z_][A-Za-z0-9_]{0,60})=(?<v>(?:[^""\\\r\n]|\\.){1,4000})""")]
    private static partial Regex QuotedEnvRx();

    // Ce que grep -n, grep -C, rg ou l'outil Read mettent avant la ligne : « fichier:12: », « fichier-12- », « 12 ».
    const string LinePrefix = @"[ \t]*(?:(?<f>(?:[A-Za-z]:)?[^:\r\n]{1,300}):\d+:|(?<f>(?:[A-Za-z]:)?[^:\r\n]{1,300}?\.\w{1,12})-\d+-|\d+[:\-\t])?";

    // clé: valeur ou clé:valeur, en début de ligne (YAML, docker compose config, Format-List, .env maison)
    [GeneratedRegex(@"(?m)^" + LinePrefix + @"[ \t]*(?:-[ \t]+)?(?<k>[0-9]*[A-Za-z_][A-Za-z0-9_.\-]{0,60})[ \t]*:[ \t]*(?:""(?<v>[^""\r\n]*)""|'(?<v>[^'\r\n]*)'|(?<v>[^\s""'][^\r\n]*?))(?:[ \t]+#[^\r\n]*)?[ \t]*\r?$")]
    private static partial Regex YamlRx();

    // clé = "valeur", clé: 'valeur', 'clé': "valeur" (code, INI, TOML, dictionnaires)
    [GeneratedRegex(@"(?<![\w$.])(?<k>[0-9]*[A-Za-z_][A-Za-z0-9_.\-]{0,60})[""']?[ \t]*[:=][ \t]*(?<q>[""'])(?:(?<v>(?:\\.|(?!\k<q>)[^\\\r\n]){1,500})|(?<v>(?:(?!\k<q>)[^\r\n]){1,500}))\k<q>")]
    private static partial Regex AssignQuotedRx();

    // CLÉ= suivi d'une valeur sans guillemets ; la fin de la valeur est cherchée par AssignedValueEnd
    [GeneratedRegex(@"(?<![\w$.])(?<k>[0-9]*[A-Za-z_][A-Za-z0-9_.\-]{0,60})=(?=[^\s""'`])")]
    private static partial Regex AssignKeyRx();

    [GeneratedRegex(@"[,;&](?=[A-Za-z_][\w.\-]*=)")]
    private static partial Regex NextPairRx();

    [GeneratedRegex(@"\.(?:[cm]?[jt]sx?|py|cs|go|rs|java|kt|php|rb|c|h|cpp|hpp|swift|vue|svelte)$", RegexOptions.IgnoreCase)]
    private static partial Regex CodeFileRx();

    [GeneratedRegex(@"\.(?:md|ps[md]?1|sh|sql|html?|razor|cshtml)$", RegexOptions.IgnoreCase)]
    private static partial Regex TextFileRx();

    // clé = valeur avec espaces, sans guillemets (INI, TOML : ~/.aws/credentials, .pypirc)
    [GeneratedRegex(@"(?m)^" + LinePrefix + @"[ \t]*(?<k>[0-9]*[A-Za-z_][A-Za-z0-9_.\-]{0,60})[ \t]+=[ \t]+(?<v>(?![#;]\s)[^\s""'][^\r\n]*?)[ \t]*\r?$")]
    private static partial Regex IniRx();

    // .pgpass : hôte:port:base:utilisateur:mot de passe (port numérique ou *). Ni « = » ni « / »
    // dans la base et l'utilisateur : « fichier:14:PATH=/usr/bin:/bin » est une ligne de grep -n.
    [GeneratedRegex(@"(?m)^[^:\s#]+:(?:\d+|\*):[^:\s=/]+:[^:\s=/]+:(?<v>(?:\\.|[^\s:\\])+)\r?$")]
    private static partial Regex PgpassRx();

    [GeneratedRegex(@"(\\[rn])+$")]
    private static partial Regex EscapedNewlineRx();

    // .netrc : « password X », sur la ligne d'une machine ou seul sur sa ligne
    [GeneratedRegex(@"(?m)(?:^|[ \t])password[ \t]+(?<v>\S+)")]
    private static partial Regex NetrcRx();

    // Structure d'un .netrc : une ligne qui commence par « machine HÔTE » ou « default », avec un login.
    [GeneratedRegex(@"(?ms)^[ \t]*(?:machine[ \t]+\S+|default)\b.*\blogin[ \t]+\S+")]
    private static partial Regex NetrcContextRx();

    // Password = x; dans une chaîne de connexion
    [GeneratedRegex(@"(?i)(?<k>password|pwd|accountkey|sharedaccesskey|client_secret|clientsecret)[ \t]*=[ \t]*(?<v>(?:(?![,&][A-Za-z_][\w.\-]*=)[^;'""\s]){1,500})")]
    private static partial Regex ConnStrRx();

    [GeneratedRegex(@"(?m)^(?<k>[A-Za-z_][A-Za-z0-9_]{2,60})[ \t]{2,}(?<v>\S[^\r\n]*?)[ \t]*\r?$")]
    private static partial Regex TableRx();
}
