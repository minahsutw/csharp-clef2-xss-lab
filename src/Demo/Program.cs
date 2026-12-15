using ClefXssLab;

// 用法:
//   沒帶 --live: 只印案例表，不打 API，不需要憑證
//   --live: 真的打 Workers AI，需要環境變數 CLOUDFLARE_ACCOUNT_ID 與 CLOUDFLARE_AUTH_TOKEN
//   --repeats N: 每組重跑次數，預設 3，耗時取中位數
//   --vague: 用模糊版 instructions，預設用精確版

var live = args.Contains("--live");
var vague = args.Contains("--vague");
var repeats = 3;
var repeatsIndex = Array.IndexOf(args, "--repeats");
if (repeatsIndex >= 0 && repeatsIndex + 1 < args.Length)
    repeats = int.Parse(args[repeatsIndex + 1]);

Console.WriteLine("Cases:");
foreach (var c in Catalog.Cases)
    Console.WriteLine($"  {c.Name,-16} expected XSS: {c.ExpectedXss,-5} input: {c.Input}");

if (!live)
{
    Console.WriteLine();
    Console.WriteLine("Offline mode. Add --live and set CLOUDFLARE_ACCOUNT_ID / CLOUDFLARE_AUTH_TOKEN to call Workers AI.");
    return 0;
}

var accountId = Environment.GetEnvironmentVariable("CLOUDFLARE_ACCOUNT_ID");
var apiToken = Environment.GetEnvironmentVariable("CLOUDFLARE_AUTH_TOKEN");
if (string.IsNullOrWhiteSpace(accountId) || string.IsNullOrWhiteSpace(apiToken))
{
    Console.Error.WriteLine("Missing CLOUDFLARE_ACCOUNT_ID or CLOUDFLARE_AUTH_TOKEN environment variable.");
    return 1;
}

var instructions = vague ? Catalog.VagueInstructions : Catalog.PreciseInstructions;
using var http = new HttpClient { Timeout = TimeSpan.FromSeconds(60) };
var client = new ClefClient(http);
var results = new List<ClefResult>();

for (var repeat = 0; repeat < repeats; repeat++)
{
    foreach (var model in Catalog.Models)
    {
        foreach (var xssCase in Catalog.Cases)
        {
            var result = await client.AskAsync(accountId, apiToken, model, xssCase, instructions);
            results.Add(result);
            Console.WriteLine(
                $"{model.Name,-10} {xssCase.Name,-16} noul {result.Noul:F4}  {result.ElapsedMs,5} ms  input_tokens {result.InputTokens}");
        }
    }
}

Console.WriteLine();
Console.WriteLine("| Model | Median ms | Avg input tokens | Price / 1M input tokens | Est. cost per 10k calls |");
Console.WriteLine("|---|---:|---:|---:|---:|");
foreach (var model in Catalog.Models)
{
    var rows = results.Where(r => r.Model == model.Name).ToList();
    var medianMs = Stats.Median(rows.Select(r => r.ElapsedMs).ToList());
    var avgTokens = rows.Average(r => r.InputTokens);
    var costPer10k = Stats.CostUsd((long)Math.Round(avgTokens * 10_000), model.PricePerMillionInputTokens);
    Console.WriteLine(
        $"| {model.Name} | {medianMs:F0} | {avgTokens:F1} | ${model.PricePerMillionInputTokens} | ${costPer10k:F4} |");
}

return 0;
