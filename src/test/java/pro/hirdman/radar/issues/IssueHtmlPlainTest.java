package pro.hirdman.radar.issues;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;

import org.junit.jupiter.api.Test;

class IssueHtmlPlainTest {

    @Test
    void allowedTagsBecomeLinesAndBulletsAndTheRestIsTextAsItWasWritten() {
        assertEquals("Found 12 records.\n\nFirst\n- a\n- b & c\nLast",
                IssueHtml.plain("<p>Found <b>12</b> records.</p><p>First<br><ul><li>a</li><li>b &amp; c</li></ul>Last</p>"));
        assertEquals("<script>alert(1)</script>", IssueHtml.plain("<script>alert(1)</script>"));
        assertEquals("<img src=\"http://evil.example/x\"> it's", IssueHtml.plain("<img src=\"http://evil.example/x\"> it&#39;s"));
    }

    @Test
    void linksKeepTheirTextAndLoseTheAddressTag() {
        assertEquals("See the guide.", IssueHtml.plain("See <a href=\"https://owasp.org/x\">the guide</a>."));
    }

    @Test
    void nothingMeansNothing() {
        assertEquals("", IssueHtml.plain(null));
        assertEquals("", IssueHtml.plain("  <p></p> "));
        assertFalse(IssueHtml.plain("a&nbsp;b").contains("&"));
    }
}
