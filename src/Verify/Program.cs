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
