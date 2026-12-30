import QtQuick
import QtQuick.Controls
import QtQuick.Layouts

Item {
    id: root

    // Colors are mid-tones chosen to read on both light and dark themes.
    readonly property string offColor: "#338217"
    readonly property string timedColor: "#b06000"
    readonly property string armedColor: "#7a1e1e"

    property string resultMessage: ""

    // Drives the once-a-second countdown re-evaluation.
    property int tick: 0
    readonly property int secondsRemaining: {
        void tick // dependency so this re-evaluates every second
        if (backend.gateExpiresAt <= 0)
            return 0
        return Math.max(0, Math.floor(backend.gateExpiresAt - Date.now() / 1000))
    }
    readonly property string countdownText: {
        var s = secondsRemaining
        var h = Math.floor(s / 3600)
        var m = Math.floor((s % 3600) / 60)
        var sec = s % 60
        function pad(n) { return n < 10 ? "0" + n : "" + n }
        return pad(h) + ":" + pad(m) + ":" + pad(sec)
    }

    readonly property string bannerMode: backend.gateMode
    readonly property color bannerColor: backend.gateMode === "permanent" ? armedColor
                                       : backend.gateMode === "timed" ? timedColor
                                       : offColor

    function bannerText() {
        if (backend.gateMode === "permanent")
            return qsTr("GATE IS ARMED")
        if (backend.gateMode === "timed") {
            if (backend.gateExpiresAt > 0)
                return qsTr("GATE IS ARMED: %1").arg(countdownText)
            return qsTr("GATE IS ARMED WITH A TIMER")
        }
        return qsTr("GATE IS OFF")
    }

    Timer {
        id: countdownTimer
        interval: 1000
        repeat: true
        running: backend.gateMode === "timed"
        onTriggered: root.tick = root.tick + 1
    }

    Connections {
        target: backend
        function onGateActionFinished(ok, output) {
            root.resultMessage = ok ? "" : qsTr("Failed: %1").arg(output)
        }
    }

    // ---- Locked overlay ---------------------------------------------------
    Rectangle {
        anchors.fill: parent
        color: palette.window
        opacity: backend.setupReady ? 0 : 0.92
        visible: !backend.setupReady
        z: 10
        ColumnLayout {
            anchors.centerIn: parent
            spacing: 12
            Label {
                text: qsTr("Locked")
                font.pixelSize: 22
                font.bold: true
            }
            Label {
                text: qsTr("Please finish every step on the Setup tab first.\nThe Gate will unlock once all checks pass.")
                horizontalAlignment: Text.AlignHCenter
                opacity: 0.8
            }
        }
    }

    ColumnLayout {
        anchors.fill: parent
        anchors.margins: 16
        spacing: 16
        enabled: backend.setupReady

        RowLayout {
            Layout.fillWidth: true
            spacing: 14

            Image {
                source: backend.tintedSvg("gate", palette.windowText)
                sourceSize: Qt.size(64, 64)
                Layout.preferredWidth: 64
                Layout.preferredHeight: 64
                fillMode: Image.PreserveAspectFit
                Layout.alignment: Qt.AlignTop
            }
            ColumnLayout {
                Layout.fillWidth: true
                spacing: 2
                RowLayout {
                    Layout.fillWidth: true
                    spacing: 8
                    Label {
                        text: qsTr("SSH Gate")
                        font.pixelSize: 18
                        font.bold: true
                    }
                    // Same look as Setup's Re-check button (SetupTab.qml).
                    Button {
                        id: refreshButton
                        objectName: "gateRefreshButton"
                        text: ""
                        Layout.preferredWidth: 36
                        Layout.preferredHeight: 36
                        width: 36
                        height: 36
                        wheelEnabled: false
                        enabled: !backend.busy
                        Accessible.name: qsTr("Re-check the gate state now")
                        ToolTip.text: qsTr("Re-check the gate state now. Thumbturn also checks it every 5 seconds on its own, so this is only needed after the gate was changed outside the app (for example from a terminal).")
                        ToolTip.visible: hovered
                        contentItem: Item {
                            anchors.fill: parent
                            Image {
                                anchors.centerIn: parent
                                source: backend.tintedSvg("refresh", palette.windowText)
                                sourceSize: Qt.size(18, 18)
                                width: 18
                                height: 18
                                fillMode: Image.PreserveAspectFit
                                opacity: refreshButton.enabled ? 1.0 : 0.4
                            }
                        }
                        onClicked: backend.refreshGateState()
                    }
                    BusyIndicator {
                        running: backend.busy
                        visible: running
                        Layout.preferredWidth: 32
                        Layout.preferredHeight: 32
                    }
                    Item { Layout.fillWidth: true }
                }
            }
        }

        // Status banner
        Rectangle {
            id: banner
            Layout.fillWidth: true
            implicitHeight: bannerRow.implicitHeight + 28
            radius: 8
            color: root.bannerColor

            RowLayout {
                id: bannerRow
                anchors.fill: parent
                anchors.margins: 14
                spacing: 12

                Image {
                    Layout.alignment: Qt.AlignVCenter
                    source: backend.tintedSvg(backend.gateMode === "off" ? "gate-locked" : "gate-armed", palette.windowText)
                    sourceSize: Qt.size(40, 40)
                    Layout.preferredWidth: 40
                    Layout.preferredHeight: 40
                    fillMode: Image.PreserveAspectFit
                }
                ColumnLayout {
                    id: bannerColumn
                    Layout.fillWidth: true
                    spacing: 4
                Label {
                    text: root.bannerText()
                    color: "white"
                    font.pixelSize: 20
                    font.bold: true
                    wrapMode: Text.WordWrap
                    Layout.fillWidth: true
                }
                Label {
                    color: "white"
                    opacity: 0.9
                    wrapMode: Text.WordWrap
                    Layout.fillWidth: true
                    text: backend.gateMode === "off"
                          ? qsTr("SSH public-key auth is now refused; you can still login with a password if needed.")
                          : qsTr("SSH public-key auth is now live for enabled hosts.")
                }
                Label {
                    color: "white"
                    opacity: 0.75
                    font.pixelSize: 11
                    Layout.fillWidth: true
                    text: qsTr("SSH Agent: %1, %2").arg(backend.gateAgentActive ? qsTr("running") : qsTr("NOT running")).arg(backend.gateDetail)
                }
                }
            }
        }

        // Action buttons: one row, as tall as the status banner.
        RowLayout {
            id: actionRow
            Layout.fillWidth: true
            spacing: 8

            GateButton {
                objectName: "gateStopButton"
                label: qsTr("STOP")
                stateColor: root.offColor
                tip: qsTr("Close the gate now. Existing SSH sessions are not interrupted.")
                onClicked: backend.disarmGate()
            }
            GateButton {
                objectName: "gateStart5Button"
                label: qsTr("START: 5m")
                stateColor: root.timedColor
                tip: qsTr("Open the gate for 5 minutes.")
                onClicked: backend.armGate(5)
            }
            GateButton {
                objectName: "gateStart30Button"
                label: qsTr("START: 30m")
                stateColor: root.timedColor
                tip: qsTr("Open the gate for 30 minutes.")
                onClicked: backend.armGate(30)
            }
            GateButton {
                objectName: "gateStart3hButton"
                label: qsTr("START: 3h")
                stateColor: root.timedColor
                tip: qsTr("Open the gate for 3 hours.")
                onClicked: backend.armGate(180)
            }
            PlainSpinBox {
                id: minutesSpin
                objectName: "gateMinutesSpin"
                from: 1
                to: 1800
                value: 30
                editable: true
                font.pixelSize: 18
                Layout.preferredWidth: 130
                Layout.preferredHeight: banner.height
                ToolTip.text: qsTr("Minutes (1–1800) for the START button to the right.")
                ToolTip.visible: hovered
                // Right-aligned digits (each style's text item has its own default).
                Binding {
                    target: minutesSpin.contentItem
                    property: "horizontalAlignment"
                    value: Qt.AlignRight
                }
                // ...kept clear of Breeze's up/down arrows.
                Binding {
                    target: minutesSpin.contentItem
                    property: "rightPadding"
                    value: 8
                }
            }
            GateButton {
                objectName: "gateStartCustomButton"
                label: qsTr("START")
                stateColor: root.timedColor
                tip: qsTr("Open the gate for %n minute(s), as set on the left.", "", minutesSpin.value)
                onClicked: backend.armGate(minutesSpin.value)
            }
            GateButton {
                objectName: "gateOpenButton"
                label: qsTr("OPEN")
                stateColor: root.armedColor
                tip: qsTr("Open the gate with no time limit, until you stop it or reboot (will ask to confirm).")
                onClicked: permanentDialog.open()
            }
        }

        Label {
            Layout.fillWidth: true
            wrapMode: Text.WordWrap
            opacity: 0.75
            text: qsTr("Opening the gate needs your account password. Closing does not. "
                       + "A reboot always leaves the gate closed.")
        }

        // Only failures are shown; a successful action speaks through the banner.
        Label {
            Layout.fillWidth: true
            wrapMode: Text.WordWrap
            visible: root.resultMessage.length > 0
            color: "#c0392b"
            text: root.resultMessage
        }

        // What the last close found (thumbturn-tamper-check's report).
        RowLayout {
            Layout.fillWidth: true
            visible: backend.tamperSummary.length > 0
            Label {
                objectName: "tamperSummaryLabel"
                Layout.fillWidth: true
                wrapMode: Text.WordWrap
                color: backend.tamperProblem ? "#c0392b" : palette.windowText
                opacity: backend.tamperProblem ? 1.0 : 0.75
                text: backend.tamperSummary
            }
            Button {
                objectName: "tamperDetailsButton"
                text: qsTr("Details…")
                visible: backend.tamperDetails.length > 0
                onClicked: backend.showTamperDetails()
            }
        }

        Item { Layout.fillHeight: true }
    }

    // Extra-large gate action button (height of the status banner).
    // The caption is our own bold Label: Plasma's Breeze style paints a
    // Button's `text` itself, in the normal weight, so `text` stays empty.
    component GateButton: Button {
        id: gateButton
        property string label: ""
        property string tip: ""
        // Banner color of the state this button puts the gate in.
        property color stateColor: root.offColor
        Layout.fillWidth: true
        Layout.preferredWidth: 100
        Layout.preferredHeight: banner.height
        enabled: !backend.busy
        Accessible.name: label
        ToolTip.text: tip
        ToolTip.visible: hovered && tip.length > 0
        contentItem: Label {
            text: gateButton.label
            font.pixelSize: 18
            font.bold: true
            color: gateButton.palette.buttonText
            opacity: gateButton.enabled ? 1.0 : 0.5
            horizontalAlignment: Text.AlignHCenter
            verticalAlignment: Text.AlignVCenter
            elide: Text.ElideRight
        }
        // Border in stateColor, drawn over the style's
        // button like the Remotes Test buttons (OperationTab.qml): Breeze
        // draws its outline 1 px inside with a ~4 px radius; QML styles
        // expose their background's radius.
        Rectangle {
            readonly property bool styleHasRadius: gateButton.background !== null
                                                   && gateButton.background.radius !== undefined
            anchors.fill: parent
            anchors.margins: styleHasRadius ? 0 : 1
            z: 1
            radius: styleHasRadius ? gateButton.background.radius : 4
            color: "transparent"
            border.width: 2
            border.color: gateButton.stateColor
            opacity: gateButton.enabled ? 1.0 : 0.4
        }
    }

    Dialog {
        id: permanentDialog
        title: qsTr("Arm permanently?")
        modal: true
        width: 420
        x: (parent.width - width) / 2
        y: (parent.height - height) / 2
        standardButtons: Dialog.Yes | Dialog.No
        Label {
            width: parent.width
            wrapMode: Text.WordWrap
            text: qsTr("The gate will stay open until you disarm it or reboot. Any program running as you will be able to use the password-less SSH access until then. Continue?")
        }
        onAccepted: backend.armGatePermanent()
    }
}
