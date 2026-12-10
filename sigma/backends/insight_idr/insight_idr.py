from sigma.conversion.state import ConversionState
from sigma.types import re, SigmaString, SigmaNumber, SpecialChars
from sigma.rule import SigmaRule
from sigma.conversion.base import TextQueryBackend
from sigma.processing.pipeline import ProcessingPipeline
from sigma.pipelines.insight_idr import insight_idr_pipeline
from sigma.conversion.deferred import DeferredQueryExpression, DeferredTextQueryExpression
from sigma.conditions import ConditionFieldEqualsValueExpression, ConditionOR, ConditionAND
from sigma.types import SigmaCompareExpression
from typing import Union, ClassVar, Optional, Tuple, List, Dict, Any

class InsightIDRBackend(TextQueryBackend):
    """InsightIDR LEQL backend."""
    name : ClassVar[str] = "Rapid7 InsightIDR Log Entry Query Language (LEQL) Queries"
    formats : ClassVar[Dict[str, str]] = {
        "default": "Simple log search query mode",
        "leql_advanced_search": "Advanced Log Entry Query Language (LEQL) queries",
        "leql_detection_definition": "LEQL format roughly matching the 'Rule Logic' tab in ABA detection rule definition"
    }
    requires_pipeline : ClassVar[bool] = False

    # built-in pipeline
    backend_processing_pipeline : ClassVar[ProcessingPipeline] = insight_idr_pipeline()

    # in-expressions
    convert_or_as_in : ClassVar[bool] = True                     # Convert OR as in-expression
    convert_and_as_in : ClassVar[bool] = True                    # Convert AND as in-expression
    in_expressions_allow_wildcards : ClassVar[bool] = True       # Values in list can contain wildcards. If set to False (default) only plain values are converted into in-expressions.

    group_expression : ClassVar[str] = "({expr})"

    or_token : ClassVar[str] = "OR"
    and_token : ClassVar[str] = "AND"
    not_token : ClassVar[str] = "NOT"
    eq_token : ClassVar[str] = "="

    icontains_token: ClassVar[str] = "ICONTAINS"
    istarts_with_token: ClassVar[str] = "ISTARTS-WITH"

    str_double_quote : ClassVar[str] = '"'
    str_single_quote : ClassVar[str] = "'"
    str_triple_quote : ClassVar[str] = '"""'
    escape_char : ClassVar[str] = "\\"
    wildcard_multi : ClassVar[str] = "*"
    wildcard_single : ClassVar[str] = "*"

    re_expression : ClassVar[str] = "{field}=/{regex}/i"
    re_escape_char : ClassVar[str] = "\\"
    re_escape : ClassVar[Tuple[str]] = ('"')

    cidr_expression : ClassVar[str] = "{field} = IP({value})"

    compare_op_expression : ClassVar[str] = "{field} {operator} {value}"
    compare_operators : ClassVar[Dict[SigmaCompareExpression.CompareOperators, str]] = {
        SigmaCompareExpression.CompareOperators.LT  : "<",
        SigmaCompareExpression.CompareOperators.LTE : "<=",
        SigmaCompareExpression.CompareOperators.GT  : ">",
        SigmaCompareExpression.CompareOperators.GTE : ">=",
    }

    field_null_expression : ClassVar[str] = "{field} = null"

    field_in_list_expression : ClassVar[str] = "{field} IIN [{list}]"
    icontains_any_expression : ClassVar[Optional[str]] = "{field} ICONTAINS-ANY [{list}]"
    icontains_all_expression : ClassVar[Optional[str]] = "{field} ICONTAINS-ALL [{list}]"
    istartswith_any_expression : ClassVar[Optional[str]] = "{field} ISTARTS-WITH-ANY [{list}]"
    list_separator : ClassVar[str] = ", "

    unbound_value_str_expression : ClassVar[str] = '"{value}"'
    unbound_value_num_expression : ClassVar[str] = '{value}'
    unbound_value_re_expression : ClassVar[str] = '{value}'
    no_case_str_expression: ClassVar[str] = "NOCASE({value})"

    def get_quote_type(self, string_val):
        """Returns the shortest correct quote type (single, double, or trip) based on quote characters contained within an input string"""
        if '"' and "'" in string_val:
            quote = self.str_triple_quote
        elif '"' in string_val:
            quote = self.str_single_quote
        else:
            quote = self.str_double_quote

        return quote

    def classify_string_value(self, value : Union[SigmaString, SigmaNumber]) -> Tuple[str, str]:
        """Determine how a Sigma string is matched, based on the parsed SigmaString and not on its plain
        representation, so that escaped wildcard characters stay literals.

        Returns a tuple (match type, value). The match type is one of:
        * equals, startswith, endswith or contains: the value is the literal text without the
          leading and/or trailing multi-character wildcard.
        * regex: the value contains wildcards that can't be expressed by the string operators (in the
          middle, single-character wildcards). The value is an anchored regular expression.
        """
        if isinstance(value, SigmaNumber):
            return "equals", str(value)

        parts = list(value.s)
        leading = len(parts) > 0 and parts[0] == SpecialChars.WILDCARD_MULTI
        trailing = len(parts) > 1 and parts[-1] == SpecialChars.WILDCARD_MULTI
        inner = parts[1 if leading else 0:len(parts) - 1 if trailing else len(parts)]

        if all(isinstance(part, str) for part in inner):
            text = "".join(inner)
            if leading and (trailing or len(parts) == 1):
                return "contains", text
            elif leading:
                return "endswith", text
            elif trailing:
                return "startswith", text
            else:
                return "equals", text

        regex_parts = []
        for part in inner:
            if isinstance(part, str):
                regex_parts.append(re.escape(part).replace("/", "\\/"))   # re.escape doesn't escape the LEQL regex delimiter
            elif part == SpecialChars.WILDCARD_MULTI:
                regex_parts.append(".*")
            elif part == SpecialChars.WILDCARD_SINGLE:
                regex_parts.append(".")
            else:
                raise NotImplementedError(f"Placeholders are not supported by the InsightIDR backend: {value}")
        # LEQL regular expressions match partially, therefore anchor them unless a wildcard is at the boundary
        regex = ("" if leading else "^") + "".join(regex_parts) + ("" if trailing else "$")
        return "regex", regex

    def quote_string(self, value : str) -> str:
        """Quote a literal string value. LEQL has no escaping in quoted strings, the quote type is chosen by content."""
        quote = self.get_quote_type(value)
        return quote + value + quote

    def convert_condition_field_eq_val_str(self, cond : ConditionFieldEqualsValueExpression, state : ConversionState) -> Union[str, DeferredQueryExpression]:
        """Conversion of field = string value expressions"""
        field = cond.field
        match_type, val = self.classify_string_value(cond.value)
        # contains
        if match_type == "contains":
            result = field + self.token_separator + self.icontains_token + self.token_separator + self.quote_string(val)
        # startswith
        elif match_type == "startswith":
            result = field + self.token_separator + self.istarts_with_token + self.token_separator + self.quote_string(val)
        # endswith
        elif match_type == "endswith":
            escaped_val = re.escape(val).replace("/", "\\/") # re.escape is not escaping the forward slash correctly :(
            result = self.re_expression.format(field=field, regex=".*{}$".format(escaped_val))
        # wildcards that can't be expressed with string operators
        elif match_type == "regex":
            result = self.re_expression.format(field=field, regex=val)
        # plain equals
        else:
            no_case_str = self.no_case_str_expression.format(value=self.quote_string(val))
            result = field + self.token_separator + self.eq_token + self.token_separator + no_case_str

        return result

    def convert_condition_field_eq_val_re(self, cond : ConditionFieldEqualsValueExpression, state : ConversionState) -> Union[str, DeferredQueryExpression]:
        """Conversion of field matches regular expression value expressions."""
        return self.re_expression.format(
            field=cond.field,
            regex=cond.value.regexp
        )

    def decide_convert_condition_as_in_expression(self, cond : Union[ConditionOR, ConditionAND], state : ConversionState) -> bool:
        """
        Decide if an OR or AND expression should be converted as "field in (value list) or startswith/contains any/all" or as plain expression.
        """
        # Check if conversion of condition type is enabled
        if (not self.convert_or_as_in and isinstance(cond, ConditionOR)
           or not self.convert_and_as_in and isinstance(cond, ConditionAND)):
           return False

        # All arguments of the given condition must reference a field
        if not all((
            isinstance(arg, ConditionFieldEqualsValueExpression)
            for arg in cond.args
        )):
            return False

        # Build a set of all fields appearing in condition arguments
        fields = {
            arg.field
            for arg in cond.args
        }
        # All arguments must reference the same field
        if len(fields) != 1:
            return False

        # All argument values must be strings or numbers
        if not all([
            isinstance(arg.value, ( SigmaString, SigmaNumber ))
            for arg in cond.args
        ]):
           return False

        # Check for plain strings if wildcards are not allowed for string expressions.
        if not self.in_expressions_allow_wildcards and any([
            arg.value.contains_special()
            for arg in cond.args
            if isinstance(arg.value, SigmaString)
        ]):
           return False

        # All values must have the same form (e.g. all contains or all startswith), because the list
        # operator applies to all of them. Values that need a regular expression are not converted.
        match_types = {
            self.classify_string_value(arg.value)[0]
            for arg in cond.args
        }
        if len(match_types) != 1 or "regex" in match_types:
            return False

        # AND is only expressible as ICONTAINS-ALL
        if isinstance(cond, ConditionAND) and match_types != {"contains"}:
            return False

        # All checks passed, expression can be converted to in-expression
        return True

    def convert_condition_as_in_expression(self, cond : Union[ConditionOR, ConditionAND], state : ConversionState) -> Union[str, DeferredQueryExpression]:
        """Conversion of field in value list conditions."""
        classified = [self.classify_string_value(arg.value) for arg in cond.args]
        match_type = classified[0][0]
        vals = [val for _, val in classified]
        vals_formatted = self.list_separator.join([self.quote_string(val) for val in vals])
        field=cond.args[0].field

        # or-in condition
        if isinstance(cond, ConditionOR):
            # contains-any
            if match_type == "contains":
                result = self.icontains_any_expression.format(field=field, list=vals_formatted)
            # startswith-any
            elif match_type == "startswith":
                result = self.istartswith_any_expression.format(field=field, list=vals_formatted)
            # endswith-any
            elif match_type == "endswith":
                escaped_vals = [re.escape(val).replace("/", "\\/") for val in vals]
                exp = "(.*{}$)".format("$|.*".join(escaped_vals))
                result = self.re_expression.format(field=field, regex=exp)
            # iin
            else:
                result = self.field_in_list_expression.format(field=field, list=vals_formatted)
        # contains-all
        else:
            result = self.icontains_all_expression.format(field=field, list=vals_formatted)

        return result

    # finalize query for use with log search 'Advanced' option
    def finalize_query_leql_advanced_search(self, rule: SigmaRule, query: str, index: int, state: ConversionState) -> str:
        return f"""where({query})"""

    # finalize query the way it appears under Detection Rules -> Attacker Behavior Analytics -> Rule Logic
    def finalize_query_leql_detection_definition(self, rule: SigmaRule, query: str, index: int, state: ConversionState) -> str:
        entry_type = rule.logsource.category
        formatted_query = "\n  ".join(re.split("(AND |OR )", query))
        return f"""from(
  entry_type = "{entry_type}"
)
where(
  {formatted_query}
)"""

    def finalize_output_leql_advanced_search(self, queries: List[str]) -> List[str]:
        return self.finalize_output_default(queries)

    def finalize_output_leql_detection_definition(self, queries: List[str]) -> List[str]:
        return self.finalize_output_default(queries)
