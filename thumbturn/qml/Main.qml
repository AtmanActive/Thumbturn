import QtQuick
import QtQuick.Controls
import QtQuick.Layouts

ApplicationWindow {
    id: window
    width: 1200
    height: 660
    // 940: the Remotes row (fields + Send/Check/Remove key + Test) needs ~936 px.
    minimumWidth: 1040
    minimumHeight: 560
    visible: false
    title: qsTr("Thumbturn")

    header: ToolBar {
        id: tabBar
        objectName: "tabBar"
        // Deliberate: Plasma's org.kde.desktop TabButton dereferences a
        // null contentItem and spams "TypeError: Cannot read property 'y'
        // of null", so we use plain checkable buttons instead.
        property alias currentIndex: tabStack.currentIndex

        RowLayout {
            anchors.fill: parent
            anchors.leftMargin: 6
            anchors.rightMargin: 6
            spacing: 4

            ButtonGroup { id: tabGroup }

            Button {
                text: qsTr("Setup")
                checkable: true
                checked: tabStack.currentIndex === 0
                ButtonGroup.group: tabGroup
                onClicked: tabStack.currentIndex = 0
            }
            Button {
                text: qsTr("Remotes")
                checkable: true
                checked: tabStack.currentIndex === 1
                ButtonGroup.group: tabGroup
                onClicked: tabStack.currentIndex = 1
            }
            Button {
                text: qsTr("Gate")
                checkable: true
                checked: tabStack.currentIndex === 2
                ButtonGroup.group: tabGroup
                onClicked: tabStack.currentIndex = 2
            }
            Button {
                text: qsTr("Options")
                checkable: true
                checked: tabStack.currentIndex === 3
                ButtonGroup.group: tabGroup
                onClicked: tabStack.currentIndex = 3
            }
            Button {
                text: qsTr("About")
                checkable: true
                checked: tabStack.currentIndex === 4
                ButtonGroup.group: tabGroup
                onClicked: tabStack.currentIndex = 4
            }
            Item { Layout.fillWidth: true }

            // Gate state at a glance, on every tab: the countdown (orange)
            // while open on a timer, OPEN (red) with no time limit, nothing
            // while closed. Orange is the banner's; the banner's dark red
            // is too dim as text, so a brighter red is used (lighter still
            // on dark themes).
            Label {
                id: gateIndicator
                objectName: "gateIndicator"
                property int tick: 0
                readonly property int secondsLeft: {
                    void tick
                    if (backend.gateExpiresAt <= 0)
                        return -1
                    return Math.max(0, Math.floor(backend.gateExpiresAt - Date.now() / 1000))
                }
                function clock(s) {
                    function pad(n) { return n < 10 ? "0" + n : "" + n }
                    return pad(Math.floor(s / 3600)) + ":" + pad(Math.floor((s % 3600) / 60)) + ":" + pad(s % 60)
                }
                Layout.alignment: Qt.AlignVCenter
                Layout.rightMargin: 4
                visible: text.length > 0
                font.bold: true
                // 1.4× the system font (follows the desktop font size).
                font.pointSize: Qt.application.font.pointSize > 0 ? Qt.application.font.pointSize * 1.4 : 14
                font.features: { "tnum": 1 }  // steady digit widths while counting
                readonly property bool darkTheme: palette.window.hslLightness < 0.5
                color: backend.gateMode === "permanent" ? (darkTheme ? "#ff5a4f" : "#c0392b") : "#b06000"
                text: backend.gateMode === "permanent" ? qsTr("OPEN")
                    : backend.gateMode === "timed" ? (secondsLeft >= 0 ? clock(secondsLeft) : qsTr("TIMED"))
                    : ""
                Timer {
                    interval: 1000
                    repeat: true
                    running: backend.gateMode === "timed"
                    onTriggered: gateIndicator.tick++
                }
            }
        }
    }

    StackLayout {
        id: tabStack
        anchors.fill: parent
        currentIndex: 0

        SetupTab {}
        OperationTab {}
        GateTab {}
        OptionsTab {}
        AboutTab {}
    }

    // Transient toast line
    Rectangle {
        id: toast
        property string message: ""
        anchors.horizontalCenter: parent.horizontalCenter
        anchors.bottom: parent.bottom
        anchors.bottomMargin: 14
        radius: 6
        color: "#333333"
        opacity: 0
        width: Math.min(toastLabel.implicitWidth + 32, window.width - 60)
        height: toastLabel.implicitHeight + 16
        visible: opacity > 0
        z: 100

        Label {
            id: toastLabel
            anchors.centerIn: parent
            color: "#f0f0f0"
            wrapMode: Text.WordWrap
            text: toast.message
        }

        Behavior on opacity { NumberAnimation { duration: 150 } }

        Timer {
            id: toastTimer
            interval: 4000
            onTriggered: toast.opacity = 0
        }
    }

    Connections {
        target: backend
        function onToast(message) {
            toast.message = message
            toast.opacity = 1
            toastTimer.restart()
        }
        function onTamperAlert(title, details) {
            tamperDetailsDialog.show(title, details)
        }
        function onTamperDetailsRequested(title, details) {
            tamperDetailsDialog.show(title, details)
        }
    }

    // The tamper check's findings when the gate closed (also on the Gate tab).
    Dialog {
        id: tamperDetailsDialog
        objectName: "tamperDetailsDialog"
        property string details: ""
        function show(heading, text) {
            title = heading
            details = text
            open()
        }
        modal: true
        width: Math.min(680, window.width - 40)
        x: (parent.width - width) / 2
        y: Math.max(20, (parent.height - height) / 2)
        standardButtons: Dialog.Ok
        contentHeight: tamperColumn.implicitHeight
        ColumnLayout {
            id: tamperColumn
            width: tamperDetailsDialog.availableWidth
            spacing: 10
            Label {
                Layout.fillWidth: true
                wrapMode: Text.WordWrap
                text: qsTr("When the gate closed, its connections were ended and every enabled remote's "
                           + "authorized_keys was compared with how it was when the gate opened. "
                           + "Keys added meanwhile (other than Thumbturn's own) are removed; a backup "
                           + "of the file stays next to it on the remote. The audit log has the details.")
            }
            ScrollView {
                id: detailsScroll
                Layout.fillWidth: true
                Layout.preferredHeight: Math.min(detailsArea.implicitHeight,
                                                 Math.max(120, window.height - 260))
                clip: true
                TextArea {
                    id: detailsArea
                    objectName: "tamperDetailsText"
                    readOnly: true
                    wrapMode: TextEdit.Wrap
                    selectByMouse: true
                    font.family: "monospace"
                    text: tamperDetailsDialog.details
                }
            }
        }
    }
}
