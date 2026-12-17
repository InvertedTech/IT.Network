using IT.Network.Fuzz;

// Modes:
//   (no arguments)           libFuzzer mode under libfuzzer-dotnet; the target comes from ITNET_FUZZ_TARGET.
//   list                     prints the targets.
//   seeds <dir>              writes valid inputs to <dir>/<target>/seed-N.
//   run <target> <path>...   replays files (or every file in directories) and exits 1 on the first finding.
if (args.Length == 0)
{
    var name = Environment.GetEnvironmentVariable("ITNET_FUZZ_TARGET");
    if (string.IsNullOrEmpty(name))
    {
        Console.Error.WriteLine("Set ITNET_FUZZ_TARGET to the target name (see `list`).");
        return 2;
    }

    // Instrumented code must not run before LibFuzzer.Run maps the coverage memory, and the target table's static
    // initializers are instrumented, so the target is resolved on the first input.
    FuzzTarget? target = null;
    SharpFuzz.Fuzzer.LibFuzzer.Run(span =>
    {
        target ??= Targets.Find(name) ?? throw new InvalidOperationException($"Unknown fuzz target '{name}'.");
        target.Run(span.ToArray());
    });
    return 0;
}

switch (args[0])
{
    case "list":
        foreach (var target in Targets.All)
        {
            Console.WriteLine($"{target.Name,-20} {target.Description}");
        }

        return 0;

    case "seeds" when args.Length == 2:
        foreach (var target in Targets.All)
        {
            var directory = Directory.CreateDirectory(Path.Combine(args[1], target.Name));
            var seeds = target.Seeds();
            for (var i = 0; i < seeds.Count; i++)
            {
                File.WriteAllBytes(Path.Combine(directory.FullName, $"seed-{i}"), seeds[i]);
            }

            Console.WriteLine($"{target.Name}: {seeds.Count} seeds");
        }

        return 0;

    case "run" when args.Length >= 3:
    {
        var target = Targets.Find(args[1]);
        if (target is null)
        {
            Console.Error.WriteLine($"Unknown target '{args[1]}'.");
            return 2;
        }

        var files = args.Skip(2)
            .SelectMany<string, string>(path => Directory.Exists(path) ? Directory.EnumerateFiles(path, "*", SearchOption.AllDirectories).Order(StringComparer.Ordinal) : [path])
            .ToList();
        foreach (var file in files)
        {
            try
            {
                target.Run(File.ReadAllBytes(file));
            }
            catch (Exception ex)
            {
                Console.Error.WriteLine($"FINDING in {target.Name} for {file}:");
                Console.Error.WriteLine(ex);
                return 1;
            }
        }

        Console.WriteLine($"{target.Name}: {files.Count} inputs, no findings");
        return 0;
    }

    default:
        Console.Error.WriteLine("Usage: IT.Network.Fuzz [list | seeds <dir> | run <target> <path>...]");
        return 2;
}

