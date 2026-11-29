package pro.hirdman.radar;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import org.junit.jupiter.api.Test;

class VersionTest {

    @Test
    void currentIsBuildVersion() {
        assertEquals("0.3.0", Version.current());
    }

    @Test
    void atLeastComparesNumbers() {
        assertTrue(Version.atLeast("0.10.0", "0.9.0"));
        assertFalse(Version.atLeast("0.1.0", "0.2.0"));
        assertTrue(Version.atLeast("0.1.0", "0.1.0"));
        assertFalse(Version.atLeast("0.9.9", "1.0.0"));
    }

    @Test
    void atLeastToleratesOddServerVersions() {
        assertTrue(Version.atLeast("0.1.0", "0.1.0-rc1"));
        assertTrue(Version.atLeast("0.1.0", "x"));
        assertFalse(Version.atLeast("0.1.0", "0.2"));
    }

    @Test
    void aNumberIsReadDigitByDigitAndAHugeOneDoesNotWrap() {
        assertTrue(Version.atLeast("99999999999.0.0", "1.0.0"));
        assertFalse(Version.atLeast("1.0.0", "99999999999.0.0"));
        assertFalse(Version.atLeast("1.00.0", "1.1.0"));
        assertTrue(Version.atLeast("1.12.0", "1.2.0"));
        // The six-digit cap is the design (it keeps the int from overflowing), so its edge is pinned: this kills the
        // boundary mutant, which the behavior above cannot.
        assertTrue(Version.atLeast("100000.0.0", "1000000.0.0"));
        assertTrue(Version.atLeast("1000000.0.0", "100000.0.0"));
    }
}
