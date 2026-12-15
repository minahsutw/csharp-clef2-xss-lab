# [C#] Cloudflare Clef-2 XSS Test: Normal HTML Passes Now, Encoded Payload Still Scores 99%

![Clef-2 XSS Test](assets/cover.png)

中文版: [README.md](README.md)

Cloudflare recently shipped Clef-2, a decision model: you give it a state plus a question, it gives you back a probability.
I wanted to know how steady it is at judging XSS, especially whether normal HTML gets flagged.
I expected the new model plus precise instructions to handle the edge cases.
Then the encoded payload blew up: all three models scored it above 96%. Writing this down before I forget.

This repo is a small .NET 11 tool that runs the same seven inputs through clef, clef-flash, and clef-2.
Probabilities, latency, and price side by side, with the failure kept in.

## Case design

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

## Code

The full project is in this repo, no extra NuGet packages, plain HttpClient against the Workers AI REST API.
Credentials come from environment variables only, the code holds placeholders.

```csharp
var url = $"https://api.cloudflare.com/client/v4/accounts/{accountId}/ai/run/{model.ModelId}";
using var request = new HttpRequestMessage(HttpMethod.Post, url);
request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", apiToken);
request.Content = new StringContent(
    PayloadBuilder.BuildJson(model, xssCase, instructions),
    Encoding.UTF8,
    "application/json");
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

How to run:

```bash
dotnet build -c Release
dotnet test -c Release

# Offline mode prints the case table only, no API calls
dotnet run --project src/Demo -c Release

# Live mode calls Workers AI, put your own credentials in environment variables first
export CLOUDFLARE_ACCOUNT_ID="your-account-id"
export CLOUDFLARE_AUTH_TOKEN="your-api-token"
dotnet run --project src/Demo -c Release -- --live --repeats 3
dotnet run --project src/Demo -c Release -- --live --vague --repeats 1
```

## Results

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

Real build and test output:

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

## Limitations

Seven cases, one vague round. This sample cannot support an accuracy claim, let alone a production false-positive rate.
The probability is a model judgment score, not an attack success rate, and it does not replace output encoding or a sanitizer.
The encoded-payload expectation has a precondition: it is safe only if inserted as-is. If your code decodes first and then injects, the risk is back, and the model's high score is arguably right in that context.
Latency includes network and one region at one moment, your numbers will differ.
Prices and free allowances change, check the official pricing before relying on them.

## Conclusion

On normal HTML, clef-2 already answers 0.46% with the vague question, and precise instructions help without being a lifeline.
The encoded payload is the real warning: all three models cannot tell "looks like an attack" from "actually executes".
I would use this as a first-pass filter and a way to sort human review, while blocking stays with encoding and sanitizers.
Next I want to try evasion variants, mixed case, stray whitespace, inserted comments, and see whether the probabilities drop.

Reference:
- https://developers.cloudflare.com/workers-ai/models/clef-2/
- https://developers.cloudflare.com/workers-ai/models/clef/
- https://developers.cloudflare.com/workers-ai/models/clef-flash
- https://developers.cloudflare.com/changelog/post/2026-12-11-clef-2-workers-ai/

I am Mina, a technology researcher running experiments in public. Issues and corrections welcome.
