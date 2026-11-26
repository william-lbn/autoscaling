package dsga

import "fmt"

const (
	CoordinationBeginMigration         CoordinationAction = "begin_migration"
	CoordinationObserveMigrationSource CoordinationAction = "observe_migration_source"
)

// 只选择CP已创建并读回的原CRD；原请求/Source/Node/预算/QMP动作都不能自报。
type MigrationSelector struct {
	Name string `json:"name"`
	UID  string `json:"uid"`
}

func (s MigrationSelector) Validate() error {
	if ValidateID(s.Name, "actual migration name") != nil || ValidateID(s.UID, "actual migration UID") != nil {
		return fmt.Errorf("actual migration selector required")
	}
	return nil
}
func (s *MigrationSelector) UnmarshalJSON(raw []byte) error {
	type plain MigrationSelector
	var p plain
	if err := UnmarshalObject(raw, &p); err != nil {
		return err
	}
	v := MigrationSelector(p)
	if err := v.Validate(); err != nil {
		return err
	}
	*s = v
	return nil
}
