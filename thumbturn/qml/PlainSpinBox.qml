import QtQuick
import QtQuick.Controls

// SpinBox for non-negative integers shown as plain digits: no locale digit
// grouping, so a port reads "2222" (not "2,222") and minutes "1800".
// Typing is limited to digits; out-of-range values are clamped by SpinBox.
SpinBox {
    id: control

    textFromValue: function(value, locale) {
        return Number(value).toFixed(0)
    }
    valueFromText: function(text, locale) {
        var n = parseInt(String(text).replace(/[^0-9]/g, ""), 10)
        return isNaN(n) ? control.value : n
    }
    validator: RegularExpressionValidator {
        regularExpression: new RegExp("^[0-9]{0," + String(Math.max(control.from, control.to)).length + "}$")
    }
    inputMethodHints: Qt.ImhDigitsOnly
}
