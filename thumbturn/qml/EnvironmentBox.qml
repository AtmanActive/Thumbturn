import QtQuick
import QtQuick.Controls
import QtQuick.Layouts

// Collapsible, read-only view of /etc/thumbturn.env (closed by default).
// Shown on the About tab.
GroupBox {
    id: envBox
    objectName: "envBox"

    property bool expanded: false
    property var env: ({ path: "/etc/thumbturn.env", exists: false, text: "",
                         error: "", truncated: false })

    // Breeze draws the title inside the frame, flush with its top edge.
    // There, push it down by the frame padding so it sits centered in
    // the closed box (and the gap under it matches when open). Styles
    // that put the title above the frame (Fusion) keep their layout.
    property bool titleInsideFrame: false
    Component.onCompleted: titleInsideFrame = !!background && background.y === 0
    topPadding: titleInsideFrame
                ? envToggle.y + envToggle.implicitHeight + (expanded ? spacing : 0)
                : padding + envToggle.implicitHeight + spacing

    function reload() { env = backend.readEnvFile() }
    function toggle() {
        expanded = !expanded
        if (expanded) reload()  // always show the file as it is now
    }

    // Setup may (re)write the file; refresh an open drawer.
    Connections {
        target: backend
        function onChecksChanged() { if (envBox.expanded) envBox.reload() }
    }

    label: AbstractButton {
        id: envToggle
        objectName: "envToggle"
        x: envBox.leftPadding
        y: envBox.titleInsideFrame ? envBox.padding : 0
        hoverEnabled: true
        focusPolicy: Qt.StrongFocus
        Accessible.name: envBox.expanded ? qsTr("Collapse Environment")
                                         : qsTr("Expand Environment")
        onClicked: envBox.toggle()
        HoverHandler { cursorShape: Qt.PointingHandCursor }

        contentItem: RowLayout {
            spacing: 6
            // Right-pointing triangle; turns to point down when open.
            Canvas {
                id: envArrow
                property color fill: palette.windowText
                Layout.preferredWidth: 10
                Layout.preferredHeight: 10
                rotation: envBox.expanded ? 90 : 0
                Behavior on rotation { NumberAnimation { duration: 120 } }
                onFillChanged: requestPaint()
                onPaint: {
                    var ctx = getContext("2d")
                    ctx.reset()
                    ctx.fillStyle = fill
                    ctx.beginPath()
                    ctx.moveTo(1, 0)
                    ctx.lineTo(9, 5)
                    ctx.lineTo(1, 10)
                    ctx.closePath()
                    ctx.fill()
                }
            }
            Label {
                text: qsTr("Environment")
                font: envBox.font
                color: palette.windowText
            }
        }
        background: Rectangle {
            color: "transparent"
            radius: 3
            border.width: envToggle.visualFocus ? 1 : 0
            border.color: palette.highlight
        }
    }

    // Collapses to zero height when closed.
    Item {
        width: parent.width
        implicitWidth: envBody.implicitWidth
        implicitHeight: envBox.expanded ? envBody.implicitHeight : 0
        clip: true

        ColumnLayout {
            id: envBody
            width: parent.width
            visible: envBox.expanded
            spacing: 8

            Label {
                Layout.fillWidth: true
                wrapMode: Text.WordWrap
                opacity: 0.7
                text: qsTr("%1 is written by Setup and used by all components. Shown here read-only.")
                    .arg(envBox.env.path)
            }

            Label {
                Layout.fillWidth: true
                visible: !envBox.env.exists
                wrapMode: Text.WordWrap
                text: qsTr("%1 does not exist yet. It is created when the helper scripts are installed on the Setup tab.")
                    .arg(envBox.env.path)
            }
            Label {
                Layout.fillWidth: true
                visible: envBox.env.error.length > 0
                wrapMode: Text.WordWrap
                color: "#c0392b"
                text: qsTr("Cannot read %1: %2").arg(envBox.env.path).arg(envBox.env.error)
            }

            ScrollView {
                id: envScroll
                Layout.fillWidth: true
                Layout.preferredHeight: Math.min(envText.implicitHeight, 360)
                visible: envBox.env.exists && envBox.env.error.length === 0

                TextArea {
                    id: envText
                    objectName: "envText"
                    readOnly: true
                    selectByMouse: true
                    selectByKeyboard: true
                    persistentSelection: true
                    textFormat: TextEdit.PlainText
                    wrapMode: TextEdit.NoWrap
                    // The desktop's fixed-width font (e.g. Plasma's "Fixed width").
                    font.family: backend.fixedFontFamily
                    text: envBox.env.text
                }
            }

            RowLayout {
                Layout.fillWidth: true
                spacing: 8
                readonly property bool readable: envBox.env.exists && envBox.env.error.length === 0
                Label {
                    Layout.fillWidth: true
                    wrapMode: Text.WordWrap
                    opacity: 0.7
                    visible: parent.readable
                    text: envBox.env.truncated
                          ? qsTr("Showing the first 64 KiB only.")
                          : qsTr("Select text, copy selected, or copy everything.")
                }
                Item { Layout.fillWidth: true; visible: !parent.readable }
                Button {
                    text: qsTr("Reload")
                    onClicked: envBox.reload()
                }
                Button {
                    objectName: "envCopyAll"
                    text: qsTr("Copy all")
                    enabled: parent.readable && envBox.env.text.length > 0
                    onClicked: backend.copyText(envBox.env.text)
                }
            }
        }
    }
}
