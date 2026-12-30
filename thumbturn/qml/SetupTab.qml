import QtQuick
import QtQuick.Controls
import QtQuick.Layouts

Item {
    id: root

    property string setupOutput: ""
    // The stored account is read-only until the user explicitly clicks Edit.
    property bool accountEditing: backend.keyuser.length === 0

    Connections {
        target: backend
        function onSetupActionFinished(ok, output) {
            root.setupOutput = (ok ? "OK\n" : "FAILED\n") + output
        }
        function onChecksChanged() {
            // keep the view in sync; nothing else to do, repeater binds itself
        }
    }

    Flickable {
        anchors.fill: parent
        clip: true
        contentWidth: width
        contentHeight: content.implicitHeight

        ColumnLayout {
            id: content
            width: parent.width
            spacing: 12

            Item { Layout.preferredHeight: 4 }

            RowLayout {
                Layout.fillWidth: true
                Layout.leftMargin: 16
                Layout.rightMargin: 16
                spacing: 14

                Image {
                    source: backend.tintedSvg("setup", palette.windowText)
                    sourceSize: Qt.size(64, 64)
                    Layout.preferredWidth: 64
                    Layout.preferredHeight: 64
                    fillMode: Image.PreserveAspectFit
                    Layout.alignment: Qt.AlignTop
                }
                ColumnLayout {
                    Layout.fillWidth: true
                    spacing: 2
                    Label {
                        Layout.fillWidth: true
                        text: qsTr("Thumbturn setup")
                        font.pixelSize: 20
                        font.bold: true
                        wrapMode: Text.WordWrap
                    }
                    Label {
                        Layout.fillWidth: true
                        wrapMode: Text.WordWrap
                        opacity: 0.8
                        text: qsTr("Thumbturn controls a plain Linux SSH gate kept behind a locked-down system account. "
                                   + "To make it work, you must complete the steps below. "
                                   + "The Remotes and Gate tabs will unlock once the requirements are met.")
                    }
                }
            }

            // --- Bootstrap required? --------------------------------------
            Rectangle {
                Layout.fillWidth: true
                Layout.leftMargin: 16
                Layout.rightMargin: 16
                radius: 6
                color: "#b06000"
                visible: !backend.bootstrapInstalled
                Layout.preferredHeight: bannerColumn.implicitHeight + 20

                ColumnLayout {
                    id: bannerColumn
                    anchors.fill: parent
                    anchors.margins: 10
                    spacing: 4
                    Label {
                        text: qsTr("Privileged helper not installed")
                        font.bold: true
                        color: "white"
                    }
                    Label {
                        Layout.fillWidth: true
                        wrapMode: Text.WordWrap
                        color: "white"
                        text: qsTr("The Setup buttons need a one-time, root-owned install. "
                                   + "Run this once from the repository root, then press Re-check:")
                    }
                    Label {
                        text: "sudo ./bootstrap.sh"
                        font.family: "monospace"
                        font.bold: true
                        color: "white"
                        leftPadding: 8
                    }
                }
            }

            // --- Step 0: account name -----------------------------------
            GroupBox {
                Layout.fillWidth: true
                Layout.leftMargin: 16
                Layout.rightMargin: 16
                title: qsTr("The name of the Linux account that will hold the private SSH key")

                ColumnLayout {
                    width: parent.width
                    RowLayout {
                        Layout.fillWidth: true
                        TextField {
                            id: keyuserField
                            Layout.fillWidth: true
                            text: backend.keyuser
                            readOnly: !root.accountEditing
                            // No hover highlight while the field is locked.
                            hoverEnabled: root.accountEditing
                            placeholderText: qsTr("ssh-for-ai")
                            selectByMouse: true
                            color: root.accountEditing ? palette.text : palette.placeholderText
                        }
                        Button {
                            text: root.accountEditing ? qsTr("Save") : qsTr("Edit")
                            onClicked: {
                                if (!root.accountEditing) {
                                    root.accountEditing = true
                                    keyuserField.forceActiveFocus()
                                    return
                                }
                                var result = backend.saveKeyuser(keyuserField.text)
                                accountNote.text = result.message
                                accountNote.color = result.ok ? palette.text : "#c0392b"
                                if (result.ok) {
                                    root.accountEditing = false
                                }
                            }
                        }
                    }
                    Label {
                        id: accountNote
                        wrapMode: Text.WordWrap
                        Layout.fillWidth: true
                        opacity: 0.85
                        text: qsTr("Default: ssh-for-ai. Changing this does not delete the old account nor its key; it only tells Thumbturn which Linux account to manage going forward.")
                    }
                }
            }

            // --- Checks ---------------------------------------------------
            RowLayout {
                Layout.leftMargin: 16
                Layout.rightMargin: 16
                Layout.fillWidth: true
                spacing: 8
                Label {
                    text: qsTr("Setup steps")
                    font.pixelSize: 16
                    font.bold: true
                }
                BusyIndicator {
                    running: backend.busy
                    visible: running
                }
                Button {
                    id: recheckButton
                    objectName: "recheckButton"
                    text: ""
                    Layout.preferredWidth: 36
                    Layout.preferredHeight: 36
                    width: 36
                    height: 36
                    wheelEnabled: false
                    Accessible.name: qsTr("Re-check the requirements now")
                    ToolTip.text: qsTr("Re-check the requirements now")
                    ToolTip.visible: hovered
                    contentItem: Item {
                        anchors.fill: parent
                        Image {
                            objectName: "recheckIconImage"
                            anchors.centerIn: parent
                            source: backend.tintedSvg("refresh", palette.windowText)
                            sourceSize: Qt.size(18, 18)
                            width: 18
                            height: 18
                            fillMode: Image.PreserveAspectFit
                        }
                    }
                    onClicked: backend.refreshChecks()
                }
            }

            Repeater {
                model: backend.checks
                delegate: Frame {
                    Layout.fillWidth: true
                    Layout.leftMargin: 16
                    Layout.rightMargin: 16

                    RowLayout {
                        width: parent.width
                        spacing: 12
                        clip: true

                        Rectangle {
                            width: 14; height: 14; radius: 7
                            color: modelData.ok ? "#1e8e3e" : "#c5221f"
                            Layout.alignment: Qt.AlignTop
                        }
                        ColumnLayout {
                            Layout.fillWidth: true
                            spacing: 2
                            Label {
                                text: (index + 1) + ". " + modelData.title
                                font.bold: true
                                wrapMode: Text.WordWrap
                                Layout.fillWidth: true
                            }
                            Label {
                                text: modelData.detail
                                wrapMode: Text.WrapAnywhere
                                opacity: 0.85
                                Layout.fillWidth: true
                                font.family: "monospace"
                                font.pixelSize: 11
                            }
                        }
                        Button {
                            visible: !modelData.ok && modelData.action.length > 0
                            text: modelData.actionLabel
                            enabled: !backend.busy && backend.bootstrapInstalled
                            onClicked: backend.runSetupAction(modelData.action)
                        }
                    }
                }
            }

            Label {
                Layout.leftMargin: 16
                Layout.rightMargin: 16
                Layout.fillWidth: true
                visible: backend.configError.length > 0
                wrapMode: Text.WordWrap
                color: "#c0392b"
                text: qsTr("Config error: %1").arg(backend.configError)
            }

            GroupBox {
                Layout.fillWidth: true
                Layout.leftMargin: 16
                Layout.rightMargin: 16
                title: qsTr("Output of the last action")
                visible: root.setupOutput.length > 0
                TextArea {
                    width: parent.width
                    readOnly: true
                    wrapMode: TextArea.WrapAnywhere
                    text: root.setupOutput
                    font.family: "monospace"
                    font.pixelSize: 11
                    background: null
                }
            }

            Item { Layout.preferredHeight: 12 }
        }
    }
}
