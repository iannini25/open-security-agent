# Cross-site scripting (XSS) and safe rendering

## Control objective

Cross-site scripting (XSS) can occur when application data reaches a browser context interpreted as markup or script. Trace stored and reflected data, client-side rendering, rich-text previews, and third-party components to the specific sink.

## Defensive pattern

Render plain text using `element.textContent = label` or framework auto-escaping. Use context-specific handling for URLs and attributes. Allow rich HTML only through a maintained sanitizer configured for the application's allowed elements and attributes. Use CSP as an additional control and verify its effective headers.

## Vulnerable and fixed examples

Python, with the value put into the page as markup and then escaped:

```python
# Vulnerable: the value is pasted into the page as HTML
return f"<p>Hello {request.args['name']}</p>"
```

```python
# Fixed: the template escapes it for this context
return render_template_string("<p>Hello {{ name }}</p>", name=request.args["name"])
```

JavaScript, with the value written as text instead of parsed as markup:

```js
// Vulnerable: the value is parsed as markup and can carry a script
label.innerHTML = req.query.label;
```

```js
// Fixed: it stays text, and a URL goes through its own check
label.textContent = req.query.label;
link.setAttribute("href", /^https?:/i.test(req.query.url) ? req.query.url : "#");
```

## Verification

Use inert text with angle brackets, quotation marks, and ampersands. Assert the exact text and the absence of child elements in the resulting DOM. For approved rich HTML, test preserved formatting and rejected elements separately. Record the DOM and policy assertions alongside the rendering call site.

## Primary reference

- [MITRE CWE-79](https://cwe.mitre.org/data/definitions/79.html)
