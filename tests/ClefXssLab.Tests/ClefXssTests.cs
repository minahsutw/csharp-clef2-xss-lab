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
