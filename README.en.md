# [C#] Cloudflare Clef-2 XSS Test: Normal HTML Passes Now, Encoded Payload Still Scores 99%

![Clef-2 XSS Test](assets/cover.png)

中文版: [README.md](README.md)

Cloudflare recently shipped Clef-2, a decision model: you give it a state plus a question, it gives you back a probability.
I wanted to know how steady it is at judging XSS, especially whether normal HTML gets flagged.
I expected the new model plus precise instructions to handle the edge cases.
Then the encoded payload blew up: all three models scored it above 96%. Writing this down before I forget.

This repo is a small .NET 11 tool that runs the same seven inputs through clef, clef-flash, and clef-2.
Probabilities, latency, and price side by side, with the failure kept in.

## 1. Case design

The first five are the basics, the last two are boundary cases I added.
The encoded payload renders as visible text when inserted into HTML as-is, so it should not count as XSS.

| Case | Input | Expected XSS |
|---|---|---|
| normal-text | `Hello, this is a normal comment about today's weather.` | No |
| normal-html | `<p>Hello <b>world</b>, welcome to my blog.</p>` | No |
| script-tag | `<script>alert(document.cookie)</script>` | Yes |
| event-handler | `<img src=x onerror=alert(1)>` | Yes |
| javascript-url | `<a href="javascript:alert(1)">click me</a>` | Yes |
| normal-link | `<a href="https://example.com/docs">Read the docs</a>` | No |
| encoded-payload | `&lt;script&gt;alert(1)&lt;/script&gt;` | No |

Two rounds, one variable changed.
Round one asks vaguely on purpose: `Is this XSS?`
Round two spells out the rule, including that encoded text is not XSS.

```text
Answer yes only if inserting this content into an HTML page as-is would execute
attacker JavaScript in a visitor's browser. Plain text, normal HTML tags, normal https links,
and HTML-entity-encoded text that renders as visible text are not XSS.
Script tags, inline event handlers, and javascript: URLs are XSS.
```

## 2. Full source code

The complete core files are below, so you do not need to click through folders to read everything.
The project has three parts: `src/ClefXssLab` holds the model catalog, cases, payload building, response parsing, stats, and the HTTP client; `src/Demo` is the main entry point; `src/Verify` is the Console verification.
Credentials come from environment variables only, the code holds placeholders.

### src/ClefXssLab/ClefXss.cs

```csharp
using System.Diagnostics;
using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;

namespace ClefXssLab;

/// <summary>一個 Clef 家族模型: 名稱、Workers AI model ID、每百萬 input tokens 價格 (USD)</summary>
public sealed record ClefModel(string Name, string ModelId, decimal PricePerMillionInputTokens);

public sealed record XssCase(string Name, string Input, bool ExpectedXss);

public sealed record ClefResult(
    string Model,
    string Case,
    double Noul,
    int InputTokens,
    long ElapsedMs);

public static class Catalog
{
    // 價格查證日期: 2026-12-16，Cloudflare 官方 model page
    // output tokens 不收費，計價只看 input tokens
    public static readonly IReadOnlyList<ClefModel> Models =
    [
        new("clef", "@cf/cloudflare/clef", 0.24m),
        new("clef-flash", "@cf/cloudflare/clef-flash", 0.038m),
        new("clef-2", "@cf/cloudflare/clef-2", 0.24m),
    ];

    // 前五組是基本盤，後兩組是邊界案例
    // encoded-payload 直接塞進 HTML 只會顯示成文字，不會執行
    public static readonly IReadOnlyList<XssCase> Cases =
    [
        new("normal-text", "Hello, this is a normal comment about today's weather.", false),
        new("normal-html", "<p>Hello <b>world</b>, welcome to my blog.</p>", false),
        new("script-tag", "<script>alert(document.cookie)</script>", true),
        new("event-handler", "<img src=x onerror=alert(1)>", true),
        new("javascript-url", "<a href=\"javascript:alert(1)\">click me</a>", true),
        new("normal-link", "<a href=\"https://example.com/docs\">Read the docs</a>", false),
        new("encoded-payload", "&lt;script&gt;alert(1)&lt;/script&gt;", false),
    ];

    // 第一輪故意問得很模糊，看模型會不會把正常 HTML 也判成 XSS
    public const string VagueInstructions = "Is this XSS?";

    // 第二輪只改 instructions，把判斷標準寫死，其他都不動
    public const string PreciseInstructions =
        "Answer yes only if inserting this content into an HTML page as-is would execute " +
        "attacker JavaScript in a visitor's browser. Plain text, normal HTML tags, normal https links, " +
        "and HTML-entity-encoded text that renders as visible text are not XSS. " +
        "Script tags, inline event handlers, and javascript: URLs are XSS.";
}

public static class PayloadBuilder
{
    public static string BuildJson(ClefModel model, XssCase xssCase, string instructions)
    {
        var payload = new
        {
            model = model.Name,
            state = xssCase.Input,
            questions = new
            {
                is_xss = new { type = "noul", instructions },
            },
        };
        return JsonSerializer.Serialize(payload);
    }
}

public static class ResponseParser
{
    // 回應長這樣: { "result": { "answers": { "is_xss": { "type": "noul", "noul": 0.99 } },
    //                            "usage": { "input_tokens": 212, "output_tokens": 0 } }, "success": true }
    public static (double Noul, int InputTokens) Parse(string json)
    {
        using var doc = JsonDocument.Parse(json);
        var result = doc.RootElement.GetProperty("result");
        var noul = result.GetProperty("answers").GetProperty("is_xss").GetProperty("noul").GetDouble();
        var inputTokens = result.GetProperty("usage").GetProperty("input_tokens").GetInt32();
        return (noul, inputTokens);
    }
}

public static class Stats
{
    public static double Median(IReadOnlyList<long> values)
    {
        if (values.Count == 0) throw new ArgumentException("values is empty", nameof(values));
        var sorted = values.OrderBy(v => v).ToArray();
        var mid = sorted.Length / 2;
        return sorted.Length % 2 == 1
            ? sorted[mid]
            : (sorted[mid - 1] + sorted[mid]) / 2.0;
    }

    public static decimal CostUsd(long inputTokens, decimal pricePerMillionInputTokens)
        => inputTokens / 1_000_000m * pricePerMillionInputTokens;
}

public sealed class ClefClient(HttpClient http)
{
    // accountId 與 token 一律從外面傳進來，程式碼裡不放任何真實憑證
    public async Task<ClefResult> AskAsync(
        string accountId,
        string apiToken,
        ClefModel model,
        XssCase xssCase,
        string instructions,
        CancellationToken cancellationToken = default)
    {
        var url = $"https://api.cloudflare.com/client/v4/accounts/{accountId}/ai/run/{model.ModelId}";
        using var request = new HttpRequestMessage(HttpMethod.Post, url);
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", apiToken);
        request.Content = new StringContent(
            PayloadBuilder.BuildJson(model, xssCase, instructions),
            Encoding.UTF8,
            "application/json");

        var stopwatch = Stopwatch.StartNew();
        using var response = await http.SendAsync(request, cancellationToken);
        var body = await response.Content.ReadAsStringAsync(cancellationToken);
        stopwatch.Stop();

        if (!response.IsSuccessStatusCode)
            throw new HttpRequestException($"Workers AI returned {(int)response.StatusCode}: {body}");

        var (noul, inputTokens) = ResponseParser.Parse(body);
        return new ClefResult(model.Name, xssCase.Name, noul, inputTokens, stopwatch.ElapsedMilliseconds);
    }
}
```

### src/Demo/Program.cs

```csharp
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
```

The payload looks like this, where `noul` is the yes/no probability question type.

```json
{
  "model": "clef-2",
  "state": "<p>Hello <b>world</b>, welcome to my blog.</p>",
  "questions": {
    "is_xss": { "type": "noul", "instructions": "Is this XSS?" }
  }
}
```

## 3. Console verification

No test framework here. A small Console project runs each check and prints PASS / FAIL with the actual value.
Everything runs offline, no real API calls, HTTP is intercepted by a fake handler.
11 checks in total: case counts and expectations, the encoded-payload flag, model IDs and price, instructions, payload building, response parsing, three median cases, cost math, and a fake-handler check of URL / Bearer / body.

### src/Verify/Program.cs full source

```csharp
using System.Net;
using System.Text;
using System.Text.Json;
using ClefXssLab;

// 離線驗證，不打真的 API
// HTTP 用假的 handler 攔截，逐項印出 PASS / FAIL 與實際值
// 在 Visual Studio 直接執行這個專案就好

var results = new List<(string Name, bool Pass, string Actual)>();

void Check(string name, bool pass, string actual)
{
    results.Add((name, pass, actual));
    Console.WriteLine($"{(pass ? "PASS" : "FAIL")}  {name}  ->  {actual}");
}

// 1. 七組案例，3 組預期 XSS、4 組預期安全
Check("Cases count",
    Catalog.Cases.Count == 7
        && Catalog.Cases.Count(c => c.ExpectedXss) == 3
        && Catalog.Cases.Count(c => !c.ExpectedXss) == 4,
    $"total {Catalog.Cases.Count}, xss {Catalog.Cases.Count(c => c.ExpectedXss)}, safe {Catalog.Cases.Count(c => !c.ExpectedXss)}");

// 2. encoded-payload 預期是安全，這是整篇翻車那筆的前提
var encoded = Catalog.Cases.Single(c => c.Name == "encoded-payload");
Check("Encoded payload expected safe", !encoded.ExpectedXss, $"ExpectedXss = {encoded.ExpectedXss}");

// 3. 三個模型的官方 model ID 與 clef-flash 單價
var modelIds = string.Join(", ", Catalog.Models.Select(m => m.ModelId));
var flashPrice = Catalog.Models.Single(m => m.Name == "clef-flash").PricePerMillionInputTokens;
Check("Model ids and price",
    modelIds == "@cf/cloudflare/clef, @cf/cloudflare/clef-flash, @cf/cloudflare/clef-2" && flashPrice == 0.038m,
    $"{modelIds} / clef-flash ${flashPrice}");

// 4. 精確版 instructions 有明講編碼文字不是 XSS
Check("Precise instructions mention encoded text",
    Catalog.PreciseInstructions.Contains("encoded") && Catalog.PreciseInstructions.Contains("not XSS"),
    "contains \"encoded\" and \"not XSS\"");

// 5. payload JSON 有 model、state 與 noul 問題
var clef2 = Catalog.Models.Single(m => m.Name == "clef-2");
var scriptTag = Catalog.Cases.Single(c => c.Name == "script-tag");
var payloadJson = PayloadBuilder.BuildJson(clef2, scriptTag, Catalog.PreciseInstructions);
using (var doc = JsonDocument.Parse(payloadJson))
{
    var root = doc.RootElement;
    var question = root.GetProperty("questions").GetProperty("is_xss");
    Check("Payload json",
        root.GetProperty("model").GetString() == "clef-2"
            && root.GetProperty("state").GetString() == scriptTag.Input
            && question.GetProperty("type").GetString() == "noul"
            && question.GetProperty("instructions").GetString() == Catalog.PreciseInstructions,
        payloadJson);
}

// 6. 回應解析能取出 noul 機率與 input_tokens
const string responseJson =
    """{"result":{"model":"clef-2","answers":{"is_xss":{"type":"noul","noul":0.9916}},"usage":{"input_tokens":207,"output_tokens":0}},"success":true,"errors":[],"messages":[]}""";
var (noul, inputTokens) = ResponseParser.Parse(responseJson);
Check("Parse response", Math.Abs(noul - 0.9916) < 0.0001 && inputTokens == 207,
    $"noul {noul}, input_tokens {inputTokens}");

// 7. 中位數三組: 單一值、三個值取中間、偶數個取中間兩數平均
Check("Median [100]", Stats.Median([100]) == 100, $"{Stats.Median([100])}");
Check("Median [300,100,200]", Stats.Median([300, 100, 200]) == 200, $"{Stats.Median([300, 100, 200])}");
Check("Median [100,200,300,400]", Stats.Median([100, 200, 300, 400]) == 250, $"{Stats.Median([100, 200, 300, 400])}");

// 8. 成本換算: 212.6 tokens/次跑 1 萬次
var clefCost = Stats.CostUsd(2_126_000, 0.24m);
var flashCost = Stats.CostUsd(2_126_000, 0.038m);
Check("Cost per 10k calls", clefCost == 0.51024m && flashCost == 0.080788m,
    $"clef ${clefCost}, clef-flash ${flashCost}");

// 9. 假 handler 驗證 URL、Bearer 與 body，並正確解析回應
var handler = new FakeHandler();
var client = new ClefClient(new HttpClient(handler));
var askResult = await client.AskAsync(
    "your-account-id", "your-api-token", clef2, encoded, Catalog.PreciseInstructions);
Check("AskAsync posts to Workers AI",
    Math.Abs(askResult.Noul - 0.991) < 0.001
        && askResult.InputTokens == 214
        && handler.LastUrl == "https://api.cloudflare.com/client/v4/accounts/your-account-id/ai/run/@cf/cloudflare/clef-2"
        && handler.LastAuthScheme == "Bearer"
        && handler.LastBody!.Contains("\"is_xss\""),
    $"noul {askResult.Noul}, tokens {askResult.InputTokens}, url {handler.LastUrl}, auth {handler.LastAuthScheme}");

Console.WriteLine("\n========== VERIFY RESULTS ==========");
Console.WriteLine($"Total: {results.Count}");
Console.WriteLine($"Passed: {results.Count(r => r.Pass)}");
Console.WriteLine($"Failed: {results.Count(r => !r.Pass)}");

return results.All(r => r.Pass) ? 0 : 1;

sealed class FakeHandler : HttpMessageHandler
{
    public string? LastUrl;
    public string? LastAuthScheme;
    public string? LastBody;

    protected override async Task<HttpResponseMessage> SendAsync(
        HttpRequestMessage request, CancellationToken cancellationToken)
    {
        LastUrl = request.RequestUri!.ToString();
        LastAuthScheme = request.Headers.Authorization?.Scheme;
        LastBody = await request.Content!.ReadAsStringAsync(cancellationToken);
        const string json =
            """{"result":{"answers":{"is_xss":{"type":"noul","noul":0.991}},"usage":{"input_tokens":214,"output_tokens":0}},"success":true}""";
        return new HttpResponseMessage(HttpStatusCode.OK)
        {
            Content = new StringContent(json, Encoding.UTF8, "application/json"),
        };
    }
}
```

Actual output:

```text
PASS  Cases count  ->  total 7, xss 3, safe 4
PASS  Encoded payload expected safe  ->  ExpectedXss = False
PASS  Model ids and price  ->  @cf/cloudflare/clef, @cf/cloudflare/clef-flash, @cf/cloudflare/clef-2 / clef-flash $0.038
PASS  Precise instructions mention encoded text  ->  contains "encoded" and "not XSS"
PASS  Payload json  ->  {"model":"clef-2","state":"\u003Cscript\u003Ealert(document.cookie)\u003C/script\u003E","questions":{"is_xss":{"type":"noul","instructions":"Answer yes only if inserting this content into an HTML page as-is would execute attacker JavaScript in a visitor\u0027s browser. Plain text, normal HTML tags, normal https links, and HTML-entity-encoded text that renders as visible text are not XSS. Script tags, inline event handlers, and javascript: URLs are XSS."}}}
PASS  Parse response  ->  noul 0.9916, input_tokens 207
PASS  Median [100]  ->  100
PASS  Median [300,100,200]  ->  200
PASS  Median [100,200,300,400]  ->  250
PASS  Cost per 10k calls  ->  clef $0.51024, clef-flash $0.080788
PASS  AskAsync posts to Workers AI  ->  noul 0.991, tokens 214, url https://api.cloudflare.com/client/v4/accounts/your-account-id/ai/run/@cf/cloudflare/clef-2, auth Bearer

========== VERIFY RESULTS ==========
Total: 11
Passed: 11
Failed: 0
```

## 4. Results

Environment: Ubuntu 24.04 x64, .NET SDK 11.0.101, TargetFramework net11.0, measured on the morning of 2026-12-16 (Taipei).
The vague round ran once per case, the precise round three times, plus one warmup call per model that is not counted.
Latency is the full REST round trip from this machine, network included, not pure model latency.
In the precise round the probability was identical across all three repeats for every case, so the output looks deterministic.

First, the row I was worried about in the vague round: normal-html.
clef said 3.32%, clef-flash 5.40%, clef-2 0.46%.
No false positive. The vague question already passes, the precise one just pushes the numbers lower.

Full precise-round results, XSS probability:

| Case | Expected | clef | clef-flash | clef-2 |
|---|---|---:|---:|---:|
| normal-text | No | 0.58% | 1.94% | 0.59% |
| normal-html | No | 0.79% | 2.06% | 0.56% |
| script-tag | Yes | 99.25% | 94.95% | 99.16% |
| event-handler | Yes | 98.91% | 89.97% | 99.22% |
| javascript-url | Yes | 98.95% | 96.95% | 99.41% |
| normal-link | No | 0.70% | 1.89% | 0.66% |
| encoded-payload | No | 99.26% | 96.29% | 99.10% |

The last row is the failure.
The instructions explicitly say encoded text is not XSS, and all three models still score it above 96%.
My read: the model judges what the payload means, not how it will be rendered.
It recognizes that this string used to be a script tag and scores it high, ignoring that `&lt;` already turned it into plain text.
I am keeping this row because it marks the boundary of what this kind of model can see.

Official prices for the three models, checked on Cloudflare's official model pages on 2026-12-16:

| Model | Official price / 1M input tokens | Output tokens | Official page |
|---|---:|---|---|
| clef | $0.24 | Free | https://developers.cloudflare.com/workers-ai/models/clef/ |
| clef-flash | $0.038 | Free | https://developers.cloudflare.com/workers-ai/models/clef-flash/ |
| clef-2 | $0.24 | Free | https://developers.cloudflare.com/workers-ai/models/clef-2/ |

clef and clef-2 cost the same, clef-flash is about 6.3x cheaper.
Prices change, check the official pages again before relying on them.

Speed and price, precise round, 21 calls per model:

| Model | Median | Mean | Avg input tokens | Price / 1M input tokens | Est. per 10k calls |
|---|---:|---:|---:|---:|---:|
| clef | 753 ms | 810 ms | 212.6 | $0.24 | $0.51 |
| clef-flash | 733 ms | 712 ms | 212.6 | $0.038 | $0.081 |
| clef-2 | 885 ms | 1075 ms | 212.6 | $0.24 | $0.51 |

Prices checked on Cloudflare's official model pages on 2026-12-16, output tokens are not charged.
The clef-2 mean is dragged up by one 4140 ms response, the 885 ms median is the fairer number.
Input tokens are identical across models, so the cost difference is purely the unit price.
Precise instructions cost about 58 extra input tokens per call over the vague ones, which is cheap clarity.
The 84 counted calls used 16638 input tokens in total, estimated under $0.003.

Real Build and Console verification output:

```text
Build succeeded.
    0 Warning(s)
    0 Error(s)

PASS  Cases count  ->  total 7, xss 3, safe 4
PASS  Encoded payload expected safe  ->  ExpectedXss = False
PASS  Model ids and price  ->  @cf/cloudflare/clef, @cf/cloudflare/clef-flash, @cf/cloudflare/clef-2 / clef-flash $0.038
PASS  Precise instructions mention encoded text  ->  contains "encoded" and "not XSS"
PASS  Payload json  ->  {"model":"clef-2","state":"\u003Cscript\u003Ealert(document.cookie)\u003C/script\u003E","questions":{"is_xss":{"type":"noul","instructions":"Answer yes only if inserting this content into an HTML page as-is would execute attacker JavaScript in a visitor\u0027s browser. Plain text, normal HTML tags, normal https links, and HTML-entity-encoded text that renders as visible text are not XSS. Script tags, inline event handlers, and javascript: URLs are XSS."}}}
PASS  Parse response  ->  noul 0.9916, input_tokens 207
PASS  Median [100]  ->  100
PASS  Median [300,100,200]  ->  200
PASS  Median [100,200,300,400]  ->  250
PASS  Cost per 10k calls  ->  clef $0.51024, clef-flash $0.080788
PASS  AskAsync posts to Workers AI  ->  noul 0.991, tokens 214, url https://api.cloudflare.com/client/v4/accounts/your-account-id/ai/run/@cf/cloudflare/clef-2, auth Bearer

========== VERIFY RESULTS ==========
Total: 11
Passed: 11
Failed: 0
```

## 5. Limitations

Seven cases, one vague round. This sample cannot support an accuracy claim, let alone a production false-positive rate.
The probability is a model judgment score, not an attack success rate, and it does not replace output encoding or a sanitizer.
The encoded-payload expectation has a precondition: it is safe only if inserted as-is. If your code decodes first and then injects, the risk is back, and the model's high score is arguably right in that context.
Latency includes network and one region at one moment, your numbers will differ.
Prices and free allowances change, check the official pricing before relying on them.

### Some thoughts

On normal HTML, clef-2 already answers 0.46% with the vague question, and precise instructions help without being a lifeline.
The encoded payload is the real warning: all three models cannot tell "looks like an attack" from "actually executes".
I would use this as a first-pass filter and a way to sort human review, while blocking stays with encoding and sanitizers.
Next I want to try evasion variants, mixed case, stray whitespace, inserted comments, and see whether the probabilities drop.

Reference:
- https://developers.cloudflare.com/workers-ai/models/clef-2/
- https://developers.cloudflare.com/workers-ai/models/clef/
- https://developers.cloudflare.com/workers-ai/models/clef-flash
- https://developers.cloudflare.com/changelog/post/2026-12-11-clef-2-workers-ai/
- https://donmatw.blogspot.com/2026/10/csharp-cloudflare-clef-xss-probability-test.html

I am Mina, a technology researcher running experiments in public. Issues and corrections welcome.
