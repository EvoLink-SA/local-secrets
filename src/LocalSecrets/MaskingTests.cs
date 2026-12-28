namespace LocalSecrets;

// Caractères spéciaux dans les valeurs : un mot de passe est masqué en entier, quels que soient ses
// caractères, et le code reste lisible. Valeurs factices, assemblées ici pour rester lisibles.
static class MaskingTests
{
    const string A = "Qw7zR", B = "t4mKp";

    static readonly string[] Passwords =
    [
        // tous les caractères spéciaux, au début, au milieu et à la fin
        .. "!#$%&()*+,-./:;<=>?@[]^_{|}~".SelectMany(c => new[] { $"{c}{A}{B}!x", $"{A}{c}{B}!x", $"{A}{B}!x{c}" }),
        // plusieurs caractères spéciaux à la fois
        $",{A}{B}(9!hT;2&vL[8", $"({A}){B}!", $"/{A}{B}", $"~/{A}{B}", $"{A}.{B}!(x", $"{{{A}!{B}", $"<{A}!{B}>",
    ];

    public static void Run(Action<bool, string> check)
    {
        Console.WriteLine("Caractères spéciaux : masqués en entier");
        (string Name, string Format)[] forms =
        [
            ("CLÉ=valeur", "UNIFI_USER=admin\nUNIFI_PASSWORD={0}\nPORT=8443\n"),
            ("grep -n", ".env:3:unifi_password={0}\n"),
            ("grep -n, chemin Windows", "C:\\Mes Docs\\app\\.env:3:unifi_password={0}\n"),
            ("grep -C", "conf/.env-3-unifi_password={0}\n"),
            ("Read", "     3\tunifi_password={0}\n"),
            ("export", "export API_TOKEN={0}\n"),
            ("--password=", "lancé avec --password={0} --port=5432\n"),
            ("guillemets doubles", "UNIFI_PASSWORD=\"{0}\"\n"),
            ("guillemets simples", "UNIFI_PASSWORD='{0}'\n"),
            ("YAML", "db:\n  unifi_password: {0}\n  port: 5432\n"),
            ("grep -n dans un YAML", "app/compose.yml:12:      DB_PASSWORD: {0}\n"),
            ("JSON", "{{\"db_password\": \"{0}\", \"port\": 1}}"),
            ("INI", "[client]\npassword = {0}\nport = 1\n"),
            ("grep -n dans un INI", "app/my.ini:4:api_token = {0}\n"),
        ];
        foreach (var (name, format) in forms)
        {
            var leaks = new List<string>();
            foreach (var p in Passwords)
            {
                // « # » ou « ; » suivi d'un mot en tête de valeur INI, « " » : hors du format.
                var output = Mask(string.Format(format, p));
                // Aucun morceau de la valeur ne doit rester, pas même son dernier caractère.
                var expected = string.Format(format, "\0").Split('\0');
                var start = expected[0].TrimEnd();
                if (!output.StartsWith(start, StringComparison.Ordinal) || !output.EndsWith(expected[1], StringComparison.Ordinal)
                    || !IsMarker(output[expected[0].Length..^expected[1].Length])) leaks.Add(p);
            }
            check(leaks.Count == 0, $"{name} : {Passwords.Length - leaks.Count}/{Passwords.Length}" + (leaks.Count > 0 ? " ; raté : " + string.Join("  ", leaks.Take(12)) : ""));
        }
        foreach (var p in new[] { $"{A}({B}!x", $"{A}[{B}!x", $"{A},{B}!x" })
        {
            check(!Mask($"Server=db;Password={p};Database=app").Contains(B), "chaîne de connexion : " + p);
            check(!Mask($"connexion à postgres://app:{p}@db:5432/app").Contains(B), "URL : " + p);
            check(!Mask($"docker run -e 'DB_PASSWORD={p}' app").Contains(B), "argument entre guillemets simples : " + p);
        }
        check(!Mask($"src/a.ts:3:  password: \"{A}({B}!x\",").Contains(B), "grep -n : valeur entre guillemets dans du code");
        check(!Mask($"notes.md:3:password: {A}({B}!x").Contains(B), "grep -n : mot de passe dans une note");
        check(!Mask($"UNIFI_PASSWORD=\"{A}'{B}!x\"").Contains(B), "apostrophe entre guillemets doubles");
        check(!Mask($"UNIFI_PASSWORD={A}'{B}!x\n").Contains(B), "apostrophe sans guillemets");
        check(!Mask($"redis://:{A}{B}@redis:6379").Contains(B), "URL sans nom d'utilisateur");

        Console.WriteLine("Code et modèles : intacts");
        string[] clean =
        [
            "password=get_password()", "password=getpass.getpass(\"Password: \")", "password=hash(pw, 10),", "token=jwt.sign({ id }, SECRET)",
            "    password = input(\"Password: \")", "    token = response.json()[\"token\"]", "    password: await bcrypt.hash(password, 10),",
            "  password: z.string().min(8),", "  password: string;", "  password?: string | null;", "src/a.ts:12:  password: string;",
            "password=os.environ[\"DB_PASSWORD\"]", "password=os.environ[\"DB_PASSWORD\"],", "password=args[0]", "password=config.db.password,",
            "password=req.body.password||\"\"", "password=None,", "password=null;", "connect(host=h, password=None, port=1)",
            "PASSWORD=$DB_PASSWORD", "PASSWORD=$(cat /run/secrets/db)", "PASSWORD=${DB_PASSWORD:?requis}", "$env:PASSWORD=$cred.Password",
            "PASSWORD=%DB_PASSWORD%", "PASSWORD=<votre-mot-de-passe>", "password: <password>", "password: {{ vault_password }}", "password={password}",
            "f\"postgres://{user}:{password}@{host}/{db}\"", "password=%s", "grep -E 'password=(.*)' x", "grep -E 'password=([^&]+)' x", "password=(\\S+)",
            "token: string (optional)", "SSL_KEY=/etc/letsencrypt/live/x.ch/privkey.pem", "DB_SECRET=/run/secrets/db", "SSH_KEY=~/.ssh/id_ed25519",
            "SIGNING_KEY=C:\\Users\\nico\\cles\\signature.snk", "<li key={`a-${i}`}>", "<Row key={item.id} />", "sorted(x, key=lambda v: v[1])",
            "token = token[:-1]", "last_token = tokens[tokens.length - 1][0]", "tokens: Token[];", "username, password = userinfo.partition(b':')",
            "lib/a.ts:3:  authToken: AuthenticationTokenProviderFactory;", "const maskPassword = (value, other) => {",
            "https://x.ch/?token=&user=bob", "password==null", "db_password=:pw",
        ];
        foreach (var c in clean) check(Mask(c) == c, "intact : " + c);
        check(Mask($"voir https://x.ch/cb?token={A}{B}9&user=bob").EndsWith("&user=bob"), "paramètre d'URL : la suite reste visible");
        check(Mask($"user=bob,password={A}{B}!x,db=app").EndsWith(",db=app"), "liste clé=valeur : la suite reste visible");
        check(Mask($"bash -c \"PASSWORD={A}{B}!x\" && ls") is var q && q.EndsWith("\" && ls") && !q.Contains(B), "guillemet fermant conservé");

        Console.WriteLine("Tri des .env : barre oblique en tête");
        check(Classifier.Classify("DB_PASSWORD", $"/{A}{B}!x", Annotation.None).Secret, "mot de passe qui commence par / : chiffré");
        check(!Classifier.Classify("DB_SECRET", "/run/secrets/db", Annotation.None).Secret, "chemin sous un nom de secret : en clair");
    }

    static string Mask(string s) => OutputMasker.Mask(s, [], new HashSet<string>());

    static bool IsMarker(string s) => s.StartsWith("[masqué:", StringComparison.Ordinal) && s.IndexOf(']') == s.Length - 1;
}
