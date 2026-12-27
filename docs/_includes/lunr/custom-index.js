{%- comment -%}
  lunr's default pipeline strips every non-ASCII letter and stems as English, so other
  languages need their own. This is included inside the theme's per-page loop.
{%- endcomment -%}
{%- if site.lang and site.lang != "en" -%}
if (!this.isLocalized) {
  this.isLocalized = true;
  var trimPunctuation = function (token) {
    return token.update(function (text) {
      return text.replace(/^[^\p{L}\p{M}\p{N}]+|[^\p{L}\p{M}\p{N}]+$/gu, "");
    });
  };
  lunr.Pipeline.registerFunction(trimPunctuation, "trimPunctuation");
  this.pipeline.reset();
  this.pipeline.add(trimPunctuation);
  this.searchPipeline.reset();
}
{%- endif -%}
