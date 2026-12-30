import QtQuick
import QtQuick.Controls
import QtQuick.Layouts

// About: the logo (the tray icon, following the gate state) in front of the
// background rays, title, subtitle and punchline (as in
// gfx/repository-open-graph.png), credits, version, project link, and the
// read-only Environment view.
Item {
    id: root

    readonly property bool darkTheme: palette.window.hslLightness < 0.5
    // The open-graph image's cyan and orange, darker on light themes.
    readonly property color cyan: darkTheme ? "#00e5ff" : "#00798c"
    readonly property color orange: darkTheme ? "#ff9a2e" : "#b06000"
    readonly property int logoSize: 200
    readonly property url projectUrl: "https://github.com/AtmanActive/Thumbturn"
    // Rays drawn at 1.5x the image's 1280x640, so they cover the page.
    readonly property real raysScale: 1.5

    Flickable {
        id: flick
        anchors.fill: parent
        clip: true
        contentWidth: width
        contentHeight: Math.max(content.implicitHeight, height)

        // Background rays. Their crossing is pinned to the logo's center,
        // and the logo sits at a fixed top-left spot, so resizing the window
        // never moves them (only reveals more or less of them).
        Image {
            id: rays
            objectName: "aboutRays"
            z: -1
            source: backend.aboutRaysUrl
            width: 1280 * root.raysScale
            height: 640 * root.raysScale
            smooth: true
            x: content.x + logoRow.x + logo.x + logo.width / 2
               - backend.aboutRaysCrossing[0] * root.raysScale
            y: content.y + logoRow.y + logo.y + logo.height / 2
               - backend.aboutRaysCrossing[1] * root.raysScale
        }

        // Fade the rays out at the image's bottom and right edges, so a tall
        // or wide window shows no hard edge where the image ends.
        Rectangle {
            z: -0.5
            x: rays.x
            y: rays.y + rays.height - height
            width: rays.width
            height: 160
            gradient: Gradient {
                GradientStop { position: 0.0; color: "transparent" }
                GradientStop { position: 1.0; color: palette.window }
            }
        }
        Rectangle {
            z: -0.5
            x: rays.x + rays.width - width
            y: rays.y
            width: 160
            height: rays.height
            gradient: Gradient {
                orientation: Gradient.Horizontal
                GradientStop { position: 0.0; color: "transparent" }
                GradientStop { position: 1.0; color: palette.window }
            }
        }

        ColumnLayout {
            id: content
            width: flick.width
            spacing: 10

            RowLayout {
                id: logoRow
                Layout.fillWidth: true
                Layout.topMargin: 24
                Layout.leftMargin: 24
                Layout.rightMargin: 24
                spacing: 28

                // The tray icon, switching with the gate state like the tray.
                Image {
                    id: logo
                    objectName: "aboutLogo"
                    Layout.alignment: Qt.AlignTop
                    Layout.preferredWidth: root.logoSize
                    Layout.preferredHeight: root.logoSize
                    source: backend.gateIconUrl
                    sourceSize: Qt.size(root.logoSize * 2, root.logoSize * 2)
                    fillMode: Image.PreserveAspectFit
                    smooth: true
                    mipmap: true
                }

                ColumnLayout {
                    Layout.fillWidth: true
                    Layout.alignment: Qt.AlignVCenter
                    spacing: 14

                    Label {
                        objectName: "aboutTitle"
                        Layout.fillWidth: true
                        text: "THUMBTURN"
                        font.family: backend.fixedFontFamily
                        font.pixelSize: 60
                        font.bold: true
                        color: root.cyan
                    }
                    Label {
                        Layout.fillWidth: true
                        text: qsTr("A Linux desktop app for controlling SSH pre-shared-keys.")
                        font.family: backend.fixedFontFamily
                        font.pixelSize: 20
                        font.bold: true
                        color: root.cyan
                        wrapMode: Text.WordWrap
                    }
                }
            }

            // Punchline: two lines, the second one ending at the right.
            ColumnLayout {
                Layout.fillWidth: true
                Layout.topMargin: 14
                Layout.leftMargin: 24
                Layout.rightMargin: 24
                spacing: 4

                Label {
                    Layout.fillWidth: true
                    text: qsTr("Give your agents SSH access to your servers,")
                    font.family: backend.fixedFontFamily
                    font.pixelSize: 20
                    font.italic: true
                    color: root.cyan
                    wrapMode: Text.WordWrap
                }
                Label {
                    Layout.fillWidth: true
                    horizontalAlignment: Text.AlignRight
                    text: qsTr("but make sure you can take it back.")
                    font.family: backend.fixedFontFamily
                    font.pixelSize: 20
                    font.italic: true
                    color: root.orange
                    wrapMode: Text.WordWrap
                }
            }

            // Credits, version, link (centered).
            ColumnLayout {
                Layout.fillWidth: true
                Layout.topMargin: 22
                Layout.leftMargin: 24
                Layout.rightMargin: 24
                spacing: 4

                Label {
                    Layout.fillWidth: true
                    horizontalAlignment: Text.AlignHCenter
                    text: qsTr("Developed by AtmanActive 2026.")
                }
                Label {
                    Layout.fillWidth: true
                    horizontalAlignment: Text.AlignHCenter
                    objectName: "aboutVersion"
                    text: qsTr("Version %1").arg(backend.appVersion)
                }
                Label {
                    id: link
                    objectName: "aboutLink"
                    // Sized to its text and centered as an item: a full-width
                    // label with centered StyledText misses link clicks.
                    Layout.alignment: Qt.AlignHCenter
                    text: "<a href=\"" + root.projectUrl + "\">" + root.projectUrl + "</a>"
                    textFormat: Text.StyledText
                    linkColor: palette.link
                    onLinkActivated: function(url) { backend.openUrl(url) }
                    HoverHandler { cursorShape: Qt.PointingHandCursor }
                    ToolTip.text: qsTr("Open in your web browser")
                    ToolTip.visible: link.hoveredLink.length > 0
                }
            }

            EnvironmentBox {
                Layout.fillWidth: true
                Layout.topMargin: 14
                Layout.leftMargin: 16
                Layout.rightMargin: 16
            }

            Item { Layout.preferredHeight: 12 }
        }
    }
}
