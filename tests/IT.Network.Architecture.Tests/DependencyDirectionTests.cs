using System.Xml.Linq;

namespace IT.Network.Architecture.Tests;

/// <summary>
/// Enforces the package boundaries and dependency direction from docs/01-architecture.md using the
/// ProjectReference graph (compiled assemblies drop unused references, so csproj files are the source of truth).
/// </summary>
public sealed class DependencyDirectionTests
{
    // Allowed direct references for each library. Any reference not listed is a boundary violation.
    private static readonly Dictionary<string, string[]> s_allowed = new(StringComparer.Ordinal)
    {
        ["IT.HyperDHT.Native"] = [],
        ["IT.HyperDHT"] = ["IT.HyperDHT.Native", "IT.Network.Abstractions"],
        ["IT.Cryptography"] = [],
        ["IT.Identity"] = ["IT.Cryptography"],
        ["IT.Network.Abstractions"] = [],
        ["IT.Network.Security"] = ["IT.Cryptography", "IT.Identity", "IT.Network.Abstractions"],
        ["IT.Network.Discovery"] = ["IT.Identity", "IT.Network.Abstractions"],
        ["IT.Network.Swarm"] = ["IT.Network.Discovery", "IT.Network.Security", "IT.Network.Abstractions"],
        ["IT.Network.Multiplexing"] = ["IT.Network.Security", "IT.Network.Abstractions"],
        ["IT.Network"] =
        [
            "IT.HyperDHT", "IT.Network.Abstractions", "IT.Network.Security", "IT.Network.Discovery",
            "IT.Network.Swarm", "IT.Network.Multiplexing", "IT.Cryptography", "IT.Identity",
        ],
    };

    // Raw IT.HyperDHT is the only legacy surface; secure layers must never reach it directly.
    private static readonly string[] s_mustNotReachRawTransport =
        ["IT.Network.Security", "IT.Network.Discovery", "IT.Network.Swarm", "IT.Network.Multiplexing", "IT.Identity", "IT.Cryptography"];

    private static readonly Lazy<Dictionary<string, string[]>> s_graph = new(LoadGraph);

    [Fact]
    public void Every_library_in_src_is_declared_in_the_architecture()
    {
        Assert.Equal(s_allowed.Keys.Order(StringComparer.Ordinal), s_graph.Value.Keys.Order(StringComparer.Ordinal));
    }

    [Fact]
    public void Libraries_reference_only_permitted_projects()
    {
        var violations = s_graph.Value
            .SelectMany(p => p.Value.Where(r => !s_allowed.GetValueOrDefault(p.Key, []).Contains(r)).Select(r => $"{p.Key} -> {r}"))
            .ToList();

        Assert.Empty(violations);
    }

    [Fact]
    public void Secure_layers_cannot_reach_raw_transport_transitively()
    {
        foreach (var project in s_mustNotReachRawTransport)
        {
            var reachable = Reachable(project);
            Assert.DoesNotContain("IT.HyperDHT", reachable);
            Assert.DoesNotContain("IT.HyperDHT.Native", reachable);
        }
    }

    [Fact]
    public void Project_graph_is_acyclic()
    {
        foreach (var project in s_graph.Value.Keys)
        {
            Assert.DoesNotContain(project, Reachable(project));
        }
    }

    private static HashSet<string> Reachable(string start)
    {
        var seen = new HashSet<string>(StringComparer.Ordinal);
        var stack = new Stack<string>(s_graph.Value.GetValueOrDefault(start, []));
        while (stack.TryPop(out var next))
        {
            if (seen.Add(next))
            {
                foreach (var r in s_graph.Value.GetValueOrDefault(next, []))
                {
                    stack.Push(r);
                }
            }
        }

        return seen;
    }

    private static Dictionary<string, string[]> LoadGraph()
    {
        var src = Path.Combine(FindRepositoryRoot(), "src");
        return Directory.GetFiles(src, "*.csproj", SearchOption.AllDirectories).ToDictionary(
            path => Path.GetFileNameWithoutExtension(path),
            path => XDocument.Load(path)
                .Descendants("ProjectReference")
                .Select(e => Path.GetFileNameWithoutExtension(e.Attribute("Include")!.Value.Replace('\\', Path.DirectorySeparatorChar)))
                .ToArray(),
            StringComparer.Ordinal);
    }

    private static string FindRepositoryRoot()
    {
        for (var dir = new DirectoryInfo(AppContext.BaseDirectory); dir is not null; dir = dir.Parent)
        {
            if (File.Exists(Path.Combine(dir.FullName, "IT.Network.slnx")))
            {
                return dir.FullName;
            }
        }

        throw new InvalidOperationException("Repository root (IT.Network.slnx) not found above " + AppContext.BaseDirectory);
    }
}
