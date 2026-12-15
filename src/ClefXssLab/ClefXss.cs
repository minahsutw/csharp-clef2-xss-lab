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
