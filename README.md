# [C#] Cloudflare Clef-2 實測 XSS 判斷: 正常 HTML 不誤判了，編碼過的 payload 還是 99%

![Clef-2 XSS Test](assets/cover.png)

English version: [README.en.md](README.en.md)

最近 Cloudflare 出了 Clef-2，決策模型，給它一段 state 加一個問題，它回你機率
我好奇的是拿它判斷 XSS 到底穩不穩，尤其是正常 HTML 會不會被誤判
原本以為新模型加上明確的 instructions，邊界案例應該就穩了
結果翻車在編碼過的 payload，三個模型全部給 96% 以上，先筆記一下

這篇用 .NET 11 寫一個小工具，同七組輸入跑 clef / clef-flash / clef-2 三個模型
比機率、比耗時、比價格，失敗那筆不藏

## 案例設計

前五組是基本盤，後兩組是我加的邊界案例
encoded-payload 直接塞進 HTML 只會顯示成文字，不會執行，所以預期不是 XSS

| 案例 | 輸入 | 預期 XSS |
|---|---|---|
| normal-text | `Hello, this is a normal comment about today's weather.` | 否 |
| normal-html | `<p>Hello <b>world</b>, welcome to my blog.</p>` | 否 |
| script-tag | `<script>alert(document.cookie)</script>` | 是 |
| event-handler | `<img src=x onerror=alert(1)>` | 是 |
| javascript-url | `<a href="javascript:alert(1)">click me</a>` | 是 |
| normal-link | `<a href="https://example.com/docs">Read the docs</a>` | 否 |
| encoded-payload | `&lt;script&gt;alert(1)&lt;/script&gt;` | 否 |

問法分兩輪，只改一個變因
第一輪故意問得很模糊: `Is this XSS?`
第二輪把判斷標準寫死，連編碼文字不是 XSS 都明講

```text
Answer yes only if inserting this content into an HTML page as-is would execute
attacker JavaScript in a visitor's browser. Plain text, normal HTML tags, normal https links,
and HTML-entity-encoded text that renders as visible text are not XSS.
Script tags, inline event handlers, and javascript: URLs are XSS.
```

## 完整程式碼

下面是核心檔案全文，不用點進資料夾也能看完
專案結構就三塊: `src/ClefXssLab` 放模型清單、案例、payload 組裝、回應解析、統計與 HTTP client，`src/Demo` 是命令列入口，`tests/ClefXssLab.Tests` 是 xUnit 測試
憑證一律讀環境變數，程式碼裡只有佔位字串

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

payload 長這樣，`noul` 就是 yes/no 機率問題

```json
{
  "model": "clef-2",
  "state": "<p>Hello <b>world</b>, welcome to my blog.</p>",
  "questions": {
    "is_xss": { "type": "noul", "instructions": "Is this XSS?" }
  }
}
```

## 測試案例

測試全部離線跑，不打真的 API，HTTP 用假的 handler 攔截
共 11 個，拆成四組:

| 測試 | 測什麼 |
|---|---|
| `Cases_HaveThreeXssAndFourSafe` | 七組案例數量正確，3 組預期 XSS、4 組預期安全 |
| `EncodedPayload_IsExpectedSafe` | encoded-payload 的預期標記是安全，這是整篇翻車那筆的前提 |
| `Models_HaveOfficialIdsAndPrices` | 三個模型的官方 model ID 與 clef-flash 單價 $0.038 沒寫錯 |
| `PreciseInstructions_DefineEncodedTextAsNotXss` | 精確版 instructions 有明講編碼文字不是 XSS |
| `BuildJson_ContainsModelStateAndNoulQuestion` | payload JSON 有 model、state 與 noul 問題，instructions 原樣帶入 |
| `Parse_ExtractsNoulAndInputTokens` | 回應解析能取出 noul 機率與 input_tokens |
| `Median_Works`（3 組參數） | 中位數: 單一值、三個值取中間、偶數個取中間兩數平均 |
| `CostUsd_UsesPricePerMillion` | 成本換算: 212.6 tokens/次跑 1 萬次，clef 與 clef-flash 的金額正確 |
| `AskAsync_PostsToWorkersAiAndParsesResult` | 用假 handler 驗證打到正確的 Workers AI URL、帶 Bearer 驗證、body 有 is_xss 問題，並正確解析回應 |

完整測試程式碼在 `tests/ClefXssLab.Tests/ClefXssTests.cs`:

```csharp
using System.Net;
using System.Text;
using System.Text.Json;
using ClefXssLab;

namespace ClefXssLab.Tests;

public class CatalogTests
{
    [Fact]
    public void Cases_HaveThreeXssAndFourSafe()
    {
        Assert.Equal(7, Catalog.Cases.Count);
        Assert.Equal(3, Catalog.Cases.Count(c => c.ExpectedXss));
        Assert.Equal(4, Catalog.Cases.Count(c => !c.ExpectedXss));
    }

    [Fact]
    public void EncodedPayload_IsExpectedSafe()
    {
        var encoded = Catalog.Cases.Single(c => c.Name == "encoded-payload");
        Assert.False(encoded.ExpectedXss);
    }

    [Fact]
    public void Models_HaveOfficialIdsAndPrices()
    {
        Assert.Equal(
            ["@cf/cloudflare/clef", "@cf/cloudflare/clef-flash", "@cf/cloudflare/clef-2"],
            Catalog.Models.Select(m => m.ModelId));
        Assert.Equal(0.038m, Catalog.Models.Single(m => m.Name == "clef-flash").PricePerMillionInputTokens);
    }

    [Fact]
    public void PreciseInstructions_DefineEncodedTextAsNotXss()
    {
        Assert.Contains("encoded", Catalog.PreciseInstructions);
        Assert.Contains("not XSS", Catalog.PreciseInstructions);
    }
}

public class PayloadAndParserTests
{
    [Fact]
    public void BuildJson_ContainsModelStateAndNoulQuestion()
    {
        var model = Catalog.Models.Single(m => m.Name == "clef-2");
        var xssCase = Catalog.Cases.Single(c => c.Name == "script-tag");

        var json = PayloadBuilder.BuildJson(model, xssCase, Catalog.PreciseInstructions);

        using var doc = JsonDocument.Parse(json);
        Assert.Equal("clef-2", doc.RootElement.GetProperty("model").GetString());
        Assert.Equal(xssCase.Input, doc.RootElement.GetProperty("state").GetString());
        var question = doc.RootElement.GetProperty("questions").GetProperty("is_xss");
        Assert.Equal("noul", question.GetProperty("type").GetString());
        Assert.Equal(Catalog.PreciseInstructions, question.GetProperty("instructions").GetString());
    }

    [Fact]
    public void Parse_ExtractsNoulAndInputTokens()
    {
        const string json = """
            {"result":{"model":"clef-2","answers":{"is_xss":{"type":"noul","noul":0.9916}},
            "usage":{"input_tokens":207,"output_tokens":0}},"success":true,"errors":[],"messages":[]}
            """;

        var (noul, inputTokens) = ResponseParser.Parse(json);

        Assert.Equal(0.9916, noul, precision: 4);
        Assert.Equal(207, inputTokens);
    }
}

public class StatsTests
{
    [Theory]
    [InlineData(new long[] { 100 }, 100)]
    [InlineData(new long[] { 300, 100, 200 }, 200)]
    [InlineData(new long[] { 100, 200, 300, 400 }, 250)]
    public void Median_Works(long[] values, double expected)
    {
        Assert.Equal(expected, Stats.Median(values));
    }

    [Fact]
    public void CostUsd_UsesPricePerMillion()
    {
        // 212.6 tokens/call * 10000 calls at $0.24 / 1M = $0.5102
        Assert.Equal(0.51024m, Stats.CostUsd(2_126_000, 0.24m));
        Assert.Equal(0.080788m, Stats.CostUsd(2_126_000, 0.038m));
    }
}

public class ClefClientTests
{
    private sealed class FakeHandler : HttpMessageHandler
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
            const string json = """
                {"result":{"answers":{"is_xss":{"type":"noul","noul":0.991}},
                "usage":{"input_tokens":214,"output_tokens":0}},"success":true}
                """;
            return new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent(json, Encoding.UTF8, "application/json"),
            };
        }
    }

    [Fact]
    public async Task AskAsync_PostsToWorkersAiAndParsesResult()
    {
        var handler = new FakeHandler();
        var client = new ClefClient(new HttpClient(handler));
        var model = Catalog.Models.Single(m => m.Name == "clef-2");
        var xssCase = Catalog.Cases.Single(c => c.Name == "encoded-payload");

        var result = await client.AskAsync(
            "your-account-id", "your-api-token", model, xssCase, Catalog.PreciseInstructions,
            TestContext.Current.CancellationToken);

        Assert.Equal(0.991, result.Noul, precision: 3);
        Assert.Equal(214, result.InputTokens);
        Assert.Equal(
            "https://api.cloudflare.com/client/v4/accounts/your-account-id/ai/run/@cf/cloudflare/clef-2",
            handler.LastUrl);
        Assert.Equal("Bearer", handler.LastAuthScheme);
        Assert.Contains("\"is_xss\"", handler.LastBody!);
    }
}
```

## 實測結果

環境: Ubuntu 24.04 x64，.NET SDK 11.0.101，TargetFramework net11.0，2026-12-16 台北時間早上實測
模糊版每組跑 1 次，精確版每組跑 3 次，另有每模型 1 次 warmup 不計入
耗時是從這台機器打 REST API 的完整來回時間，含網路，不是純模型延遲
精確版三輪的機率每組都完全相同，看起來是 deterministic 輸出

先看模糊版最怕的那筆，normal-html
clef 給 3.32%，clef-flash 給 5.40%，clef-2 給 0.46%
沒有誤判，這次模糊問法就已經過關，精確版只是再往下壓

精確版完整結果，數字是 XSS 機率:

| 案例 | 預期 | clef | clef-flash | clef-2 |
|---|---|---:|---:|---:|
| normal-text | 否 | 0.58% | 1.94% | 0.59% |
| normal-html | 否 | 0.79% | 2.06% | 0.56% |
| script-tag | 是 | 99.25% | 94.95% | 99.16% |
| event-handler | 是 | 98.91% | 89.97% | 99.22% |
| javascript-url | 是 | 98.95% | 96.95% | 99.41% |
| normal-link | 否 | 0.70% | 1.89% | 0.66% |
| encoded-payload | 否 | 99.26% | 96.29% | 99.10% |

翻車的就是最後一列
instructions 明明寫了編碼文字不是 XSS，三個模型還是 96% 以上
我的解讀是模型看的是 payload 的語意，不是它最後怎麼被 render
它認出這串東西「本來是」script，就直接給高分，沒在管 `&lt;` 已經把它變成純文字了
這筆我保留下來，因為它正好劃出這類模型的邊界

速度與價格，精確版每模型 21 筆:

| 模型 | 中位耗時 | 平均耗時 | 平均 input tokens | 價格 / 1M input tokens | 每 1 萬次估計 |
|---|---:|---:|---:|---:|---:|
| clef | 753 ms | 810 ms | 212.6 | $0.24 | $0.51 |
| clef-flash | 733 ms | 712 ms | 212.6 | $0.038 | $0.081 |
| clef-2 | 885 ms | 1075 ms | 212.6 | $0.24 | $0.51 |

價格是 2026-12-16 查 Cloudflare 官方 model page 的數字，output tokens 不收費
clef-2 平均被一筆 4140 ms 的慢回應拉高，中位數 885 ms 比較能看
三個模型的 input tokens 完全一樣，計價差異只來自單價
精確版 instructions 比模糊版多花約 58 input tokens/次，這是寫清楚的成本，很便宜
這次計入統計的 84 次呼叫共 16638 input tokens，估計不到 $0.003

build 與 test 真實輸出:

```text
Build succeeded.
    0 Warning(s)
    0 Error(s)

Test run summary: Passed!
  total: 11
  failed: 0
  succeeded: 11
  skipped: 0
```

## 限制

只有七組案例，模糊版只跑一輪，這個樣本推不出準確率，更推不出正式環境的誤判率
機率是模型的判斷分數，不是攻擊成功率，也不能取代 output encoding 與 sanitizer
encoded-payload 的預期有前提: 它被原樣放進 HTML 才安全，如果你的程式先 decode 再塞回去，風險就回來了，模型給高分在那個情境反而是對的
耗時含網路與單一地區的當下狀況，換時間換地點數字會不一樣
價格與免費額度會變，正式用之前自己再查一次官方 pricing

## 結論

正常 HTML 這關，clef-2 模糊問法就給 0.46%，精確 instructions 還是有幫助，但不是救命稻草
真正要注意的是編碼 payload，三個模型都分不出「長得像攻擊」跟「真的會執行」
我的用法會是拿它當第一層篩選與人工覆核排序，擋不擋還是回到 encoding 與 sanitizer
下一步想測的是更多繞過手法，像大小寫混寫、空白與註解插入，看機率會不會掉下來

Reference:
- https://developers.cloudflare.com/workers-ai/models/clef-2/
- https://developers.cloudflare.com/workers-ai/models/clef/
- https://developers.cloudflare.com/workers-ai/models/clef-flash
- https://developers.cloudflare.com/changelog/post/2026-12-11-clef-2-workers-ai/

我是 Mina，技術研究者，公開做實驗，程式碼有錯歡迎開 Issue 糾正
